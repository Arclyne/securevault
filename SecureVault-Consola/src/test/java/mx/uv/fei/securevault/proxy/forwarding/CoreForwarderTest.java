package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import com.google.gson.JsonParser;
import mx.uv.fei.securevault.proxy.security.Secret;
import mx.uv.fei.securevault.proxy.testing.TestKeystore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;


class CoreForwarderTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final String BODY = "{\"action\":\"PING\"}";
    private static final String CORE_RESPONSE = "{\"status\":\"OK\",\"data\":{}}";
    private static final String CLIENT_IP = "192.168.1.30";
    private static final long EPOCH_SECONDS = 1765458000L;
    private static final int CONNECT_TIMEOUT_MILLIS = 2000;
    private static final int RESPONSE_TIMEOUT_MILLIS = 3000;
    private static final int SHORT_RESPONSE_TIMEOUT_MILLIS = 300;
    private static final int GUARD_SECONDS = 10;
    private static final int MAX_BYTES = 1024 * 1024;
    private static final Pattern CORE_NONCE_FORMAT = Pattern.compile("^[A-Za-z0-9-]{16,64}$");

    @TempDir
    Path folder;

    private Path keystorePath;
    private Path trustStorePath;
    private ScheduledExecutorService scheduler;

    @BeforeEach
    void setUp() throws IOException, InterruptedException, GeneralSecurityException {
        keystorePath = TestKeystore.generate(folder, "core.p12");
        trustStorePath = TestKeystore.exportTrustStore(keystorePath, folder.resolve("core-trust.p12"));
        scheduler = Executors.newSingleThreadScheduledExecutor();
    }

    @AfterEach
    void tearDown() {
        scheduler.shutdownNow();
    }

    @Test
    void forward_CoreAnswers_ReturnsCoreResponse()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            CoreForwarder forwarder = forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS);

            String response = forwarder.forward(BODY, CLIENT_IP);

            assertEquals(CORE_RESPONSE, response);
        }
    }

    @Test
    void forward_ValidBody_CoreReceivesValidSignature()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            CoreForwarder forwarder = fixedForwarder(core.port());
            String expected = TestCoreKeys.signature(String.join(SignedEnvelopeFactory.SIGNED_CONTENT_SEPARATOR,
                    TestCoreKeys.KEY_ID, String.valueOf(EPOCH_SECONDS), TestCoreKeys.NONCE, BODY));

            forwarder.forward(BODY, CLIENT_IP);

            assertEquals(expected, receivedField(core, SignedEnvelopeFactory.SIGNATURE_FIELD));
        }
    }

    @Test
    void forward_RandomNonce_MatchesCoreNonceFormat()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            CoreForwarder forwarder = forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS);

            forwarder.forward(BODY, CLIENT_IP);

            assertTrue(CORE_NONCE_FORMAT.matcher(receivedField(core, SignedEnvelopeFactory.NONCE_FIELD)).matches());
        }
    }

    @Test
    void forward_CoreAnswers_NegotiatesAllowedProtocol()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            CoreForwarder forwarder = forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS);

            forwarder.forward(BODY, CLIENT_IP);

            assertTrue(TlsPolicy.ALLOWED_PROTOCOLS.contains(core.negotiatedProtocol()));
        }
    }

    @Test
    void forward_CoreAnswers_NegotiatesGcmCipherSuite()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            CoreForwarder forwarder = forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS);

            forwarder.forward(BODY, CLIENT_IP);

            assertTrue(TlsPolicy.ALLOWED_CIPHER_SUITES.contains(core.negotiatedCipherSuite()));
        }
    }

    @Test
    @Timeout(value = GUARD_SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void forward_CoreNeverAnswers_ThrowsIOException() throws IOException, GeneralSecurityException {
        try (FakeCore core = FakeCore.silent(keystorePath)) {
            CoreForwarder forwarder = forwarder(core.port(), SHORT_RESPONSE_TIMEOUT_MILLIS);

            assertThrows(IOException.class, () -> forwarder.forward(BODY, CLIENT_IP));
        }
    }

    @Test
    @Timeout(value = GUARD_SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void forward_CoreTricklesBytes_ThrowsIOExceptionAtDeadline() throws IOException, GeneralSecurityException {
        try (FakeCore core = FakeCore.trickling(keystorePath)) {
            CoreForwarder forwarder = forwarder(core.port(), SHORT_RESPONSE_TIMEOUT_MILLIS);

            assertThrows(IOException.class, () -> forwarder.forward(BODY, CLIENT_IP));
        }
    }

    @Test
    void forward_CoreUnreachable_ThrowsIOException() throws IOException, GeneralSecurityException {
        CoreForwarder forwarder = forwarder(freePort(), RESPONSE_TIMEOUT_MILLIS);

        assertThrows(IOException.class, () -> forwarder.forward(BODY, CLIENT_IP));
    }

    @Test
    void forward_UntrustedCertificate_ThrowsSSLException()
            throws IOException, GeneralSecurityException, InterruptedException {
        Path otherKeystore = TestKeystore.generate(folder, "other.p12");
        try (FakeCore core = FakeCore.answering(otherKeystore, CORE_RESPONSE)) {
            CoreForwarder forwarder = forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS);

            assertThrows(SSLException.class, () -> forwarder.forward(BODY, CLIENT_IP));
        }
    }

    @Test
    void forward_EnvelopeAboveLimit_ThrowsEnvelopeTooLargeException() throws IOException, GeneralSecurityException {
        CoreForwarder forwarder = forwarder(freePort(),
                envelopeFactory(Clock.systemUTC(), randomNonce(), BODY.length()));

        assertThrows(EnvelopeTooLargeException.class, () -> forwarder.forward(BODY, CLIENT_IP));
    }

    private CoreForwarder forwarder(int port, int responseTimeoutMillis)
            throws IOException, GeneralSecurityException {
        return build(port, envelopeFactory(Clock.systemUTC(), randomNonce(), MAX_BYTES), responseTimeoutMillis);
    }

    private CoreForwarder forwarder(int port, SignedEnvelopeFactory envelopeFactory)
            throws IOException, GeneralSecurityException {
        return build(port, envelopeFactory, RESPONSE_TIMEOUT_MILLIS);
    }

    private CoreForwarder fixedForwarder(int port) throws IOException, GeneralSecurityException {
        Clock fixedClock = Clock.fixed(Instant.ofEpochSecond(EPOCH_SECONDS), ZoneOffset.UTC);

        return forwarder(port, envelopeFactory(fixedClock, () -> TestCoreKeys.NONCE, MAX_BYTES));
    }

    private SignedEnvelopeFactory envelopeFactory(Clock clock, Supplier<String> nonceSupplier,
                                                  int maxEnvelopeBytes) {
        return new SignedEnvelopeFactory(TestCoreKeys.KEY_ID, TestCoreKeys.signer(), clock, nonceSupplier,
                maxEnvelopeBytes);
    }

    private CoreForwarder build(int port, SignedEnvelopeFactory envelopeFactory, int responseTimeoutMillis)
            throws IOException, GeneralSecurityException {
        SSLContext context = CoreSocketFactory.createContext(TrustStoreLoader.load(trustStorePath,
                new Secret(TestKeystore.PASSWORD.toCharArray())));
        CoreSocketFactory socketFactory = new CoreSocketFactory(context, new InetSocketAddress(LOOPBACK, port),
                CONNECT_TIMEOUT_MILLIS, responseTimeoutMillis);

        return new CoreForwarder(envelopeFactory, socketFactory, new ResponseLineReader(MAX_BYTES),
                new RequestDeadline(scheduler, responseTimeoutMillis));
    }

    private Supplier<String> randomNonce() {
        return () -> UUID.randomUUID().toString();
    }

    private String receivedField(FakeCore core, String field) throws InterruptedException {
        return JsonParser.parseString(core.receivedLine()).getAsJsonObject().get(field).getAsString();
    }

    private int freePort() throws IOException {
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }

        return port;
    }
}
