package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.proxy.security.Secret;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;


class CoreForwarderTest {

    private static final String LOOPBACK = "127.0.0.1";
    private static final String BODY = "{\"action\":\"PING\"}";
    private static final String CORE_RESPONSE = "{\"status\":\"OK\",\"data\":{}}";
    private static final String CLIENT_IP = "192.168.1.30";
    private static final int CONNECT_TIMEOUT_MILLIS = 2000;
    private static final int RESPONSE_TIMEOUT_MILLIS = 3000;
    private static final int SHORT_RESPONSE_TIMEOUT_MILLIS = 300;
    private static final int MAX_BYTES = 1024 * 1024;
    private static final Pattern CORE_NONCE_FORMAT = Pattern.compile("^[A-Za-z0-9-]{16,64}$");

    @TempDir
    Path folder;

    private Path keystorePath;

    @BeforeEach
    void setUp() throws IOException, InterruptedException {
        keystorePath = TestKeystore.generate(folder, "core.p12");
    }

    @Test
    void forward_CoreAnswers_ReturnsCoreResponse()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            String response = forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS).forward(BODY, CLIENT_IP);

            assertEquals(CORE_RESPONSE, response);
        }
    }

    @Test
    void forward_ValidBody_CoreReceivesValidSignature()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS).forward(BODY, CLIENT_IP);
            JsonObject envelope = JsonParser.parseString(core.receivedLine()).getAsJsonObject();

            String expected = TestCoreKeys.signature(String.join("\n", text(envelope, "keyId"),
                    text(envelope, "timestamp"), text(envelope, "nonce"), text(envelope, "body")));

            assertEquals(expected, text(envelope, "hmac"));
        }
    }

    @Test
    void forward_RandomNonce_MatchesCoreNonceFormat()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS).forward(BODY, CLIENT_IP);
            JsonObject envelope = JsonParser.parseString(core.receivedLine()).getAsJsonObject();

            assertTrue(CORE_NONCE_FORMAT.matcher(text(envelope, "nonce")).matches());
        }
    }

    @Test
    void forward_CoreAnswers_NegotiatesTls12OrNewer()
            throws IOException, GeneralSecurityException, EnvelopeTooLargeException, InterruptedException {
        try (FakeCore core = FakeCore.answering(keystorePath, CORE_RESPONSE)) {
            forwarder(core.port(), RESPONSE_TIMEOUT_MILLIS).forward(BODY, CLIENT_IP);

            assertTrue(Arrays.asList("TLSv1.3", "TLSv1.2").contains(core.negotiatedProtocol()));
        }
    }

    @Test
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void forward_CoreNeverAnswers_ThrowsSocketTimeoutException() throws IOException, GeneralSecurityException {
        try (FakeCore core = FakeCore.silent(keystorePath)) {
            CoreForwarder forwarder = forwarder(core.port(), SHORT_RESPONSE_TIMEOUT_MILLIS);

            assertThrows(SocketTimeoutException.class, () -> forwarder.forward(BODY, CLIENT_IP));
        }
    }

    @Test
    void forward_CoreUnreachable_ThrowsIOException() throws IOException, GeneralSecurityException {
        int closedPort = freePort();
        CoreForwarder forwarder = forwarder(closedPort, RESPONSE_TIMEOUT_MILLIS);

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
        CoreForwarder forwarder = forwarder(freePort(), RESPONSE_TIMEOUT_MILLIS, BODY.length());

        assertThrows(EnvelopeTooLargeException.class, () -> forwarder.forward(BODY, CLIENT_IP));
    }

    private CoreForwarder forwarder(int port, int responseTimeoutMillis)
            throws IOException, GeneralSecurityException {
        return forwarder(port, responseTimeoutMillis, MAX_BYTES);
    }

    private CoreForwarder forwarder(int port, int responseTimeoutMillis, int maxEnvelopeBytes)
            throws IOException, GeneralSecurityException {
        SSLContext context = CoreSocketFactory.createContext(keystorePath,
                new Secret(TestKeystore.PASSWORD.toCharArray()));
        CoreSocketFactory socketFactory = new CoreSocketFactory(context, new InetSocketAddress(LOOPBACK, port),
                CONNECT_TIMEOUT_MILLIS, responseTimeoutMillis);
        SignedEnvelopeFactory envelopeFactory = new SignedEnvelopeFactory(TestCoreKeys.KEY_ID,
                TestCoreKeys.signer(), Clock.systemUTC(), () -> UUID.randomUUID().toString(), maxEnvelopeBytes);

        return new CoreForwarder(envelopeFactory, socketFactory, new ResponseLineReader(MAX_BYTES));
    }

    private String text(JsonObject envelope, String field) {
        return envelope.get(field).getAsString();
    }

    private int freePort() throws IOException {
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }

        return port;
    }
}
