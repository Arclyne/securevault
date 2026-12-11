package mx.uv.fei.securevault.proxy;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import com.google.gson.JsonParser;
import mx.uv.fei.securevault.channel.AesGcmCipher;
import mx.uv.fei.securevault.channel.ChannelException;
import mx.uv.fei.securevault.channel.RequestSealer;
import mx.uv.fei.securevault.channel.ResponseOpener;
import mx.uv.fei.securevault.channel.SealedRequest;
import mx.uv.fei.securevault.proxy.config.ClientChannelConfig;
import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.listener.ClientListener;
import mx.uv.fei.securevault.proxy.listener.ListenerConfig;
import mx.uv.fei.securevault.proxy.security.MessageSigner;
import mx.uv.fei.securevault.proxy.security.Secret;
import mx.uv.fei.securevault.proxy.testing.MutableClock;
import mx.uv.fei.securevault.proxy.testing.TestKeystore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;


@Timeout(value = ProxyEndToEndTest.TEST_TIMEOUT_SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ProxyEndToEndTest {

    static final long TEST_TIMEOUT_SECONDS = 30L;
    private static final String LOOPBACK = "127.0.0.1";
    private static final int ANY_PORT = 0;
    private static final long START_SECONDS = 1_800_000_000L;
    private static final int MAX_SKEW_SECONDS = 120;
    private static final int NONCE_CAPACITY = 100;
    private static final int TIMEOUT_MILLIS = 15000;
    private static final int MAX_FRAME_BYTES = 3 * 1024 * 1024;
    private static final int MAX_LINE_BYTES = 4 * 1024 * 1024;
    private static final int THREADS = 4;
    private static final int CONNECTIONS_PER_IP = 4;
    private static final int REQUESTS_PER_SECOND = 50;
    private static final int LARGE_REQUESTS = 2;
    private static final String ACCESS_KEY_ID = "proxy-01";
    private static final String ENCODED_HMAC_KEY = "c2VjdXJldmF1bHQtcHJveHktdGVzdC1rZXktMzItYnl0ZXMh";
    private static final String BODY = "{\"action\":\"PING\",\"token\":\"abc\"}";
    private static final String GARBAGE_LINE = "{\"key\":\"AAAA\"}";
    private static final String LINE_END = "\n";
    private static final String CODE_FIELD = "code";
    private static final int INTEGRITY_CODE = 400;
    private static final String CORE_KEYSTORE = "core.p12";
    private static final String CORE_TRUSTSTORE = "core-trust.p12";
    private static final String PROXY_KEYSTORE = "proxy.p12";
    private static final int DOCUMENT_BYTES = 2 * 1024 * 1024;
    private static final String DOCUMENT_BODY_PREFIX = "{\"action\":\"CREATE_ORDER\",\"document\":\"";
    private static final String DOCUMENT_BODY_SUFFIX = "\"}";

    @TempDir
    Path folder;

    private MutableClock clock;
    private VerifyingCore core;
    private ClientListener listener;
    private ProxyConfig config;
    private PublicKey proxyPublicKey;
    private AesGcmCipher cipher;

    @BeforeEach
    void setUp() throws IOException, InterruptedException, GeneralSecurityException {
        SecretKey hmacKey = new SecretKeySpec(Base64.getDecoder().decode(ENCODED_HMAC_KEY), MessageSigner.ALGORITHM);
        Path coreKeystore = TestKeystore.generate(folder, CORE_KEYSTORE);
        Path trustStore = TestKeystore.exportTrustStore(coreKeystore, folder.resolve(CORE_TRUSTSTORE));
        Path proxyKeystore = TestKeystore.generate(folder, PROXY_KEYSTORE);
        proxyPublicKey = TestKeystore.read(proxyKeystore).getCertificate(TestKeystore.KEY_ALIAS).getPublicKey();
        core = VerifyingCore.start(coreKeystore, hmacKey);
        config = new ProxyConfig(LOOPBACK, core.port(), trustStore.toString(), password(), TIMEOUT_MILLIS,
                TIMEOUT_MILLIS, MAX_FRAME_BYTES, MAX_FRAME_BYTES, ACCESS_KEY_ID, hmacKey,
                new ClientChannelConfig(proxyKeystore.toString(), TestKeystore.KEY_ALIAS, password(),
                        MAX_SKEW_SECONDS, NONCE_CAPACITY),
                new ListenerConfig(LOOPBACK, ANY_PORT, THREADS, CONNECTIONS_PER_IP, REQUESTS_PER_SECOND,
                        REQUESTS_PER_SECOND, MAX_LINE_BYTES, LARGE_REQUESTS, TIMEOUT_MILLIS));
        clock = new MutableClock(START_SECONDS);
        listener = ProxyAssembler.assemble(config, clock);
        clock.advanceSeconds(MAX_SKEW_SECONDS + 1);
        Thread serveThread = new Thread(listener::serve);
        serveThread.setDaemon(true);
        serveThread.start();
        cipher = new AesGcmCipher(new SecureRandom());
    }

    @AfterEach
    void tearDown() throws IOException {
        if (listener != null) {
            listener.stop();
        }
        if (core != null) {
            core.close();
        }
    }

    @Test
    void request_SealedByClient_ReachesCoreAndComesBackSealed()
            throws IOException, GeneralSecurityException, ChannelException {
        SealedRequest request = seal();

        String response = new ResponseOpener(cipher).open(exchange(request.getLine()), request.getMessageKey());

        assertEquals(BODY, JsonParser.parseString(response).getAsJsonObject().getAsJsonObject(VerifyingCore.DATA_FIELD)
                .get(VerifyingCore.ECHO_FIELD).getAsString());
    }

    @Test
    void request_TwoMebibyteDocument_ReachesCoreIntact()
            throws IOException, GeneralSecurityException, ChannelException {
        String body = DOCUMENT_BODY_PREFIX + Base64.getEncoder().encodeToString(new byte[DOCUMENT_BYTES])
                + DOCUMENT_BODY_SUFFIX;
        SealedRequest request = new RequestSealer(proxyPublicKey, cipher, clock).seal(body);

        String response = new ResponseOpener(cipher).open(exchange(request.getLine()), request.getMessageKey());

        assertEquals(body, JsonParser.parseString(response).getAsJsonObject().getAsJsonObject(VerifyingCore.DATA_FIELD)
                .get(VerifyingCore.ECHO_FIELD).getAsString());
    }

    @Test
    void request_ReplayedOnNewConnection_ReturnsSealedIntegrityError()
            throws IOException, GeneralSecurityException, ChannelException {
        SealedRequest request = seal();
        exchange(request.getLine());

        String response = new ResponseOpener(cipher).open(exchange(request.getLine()), request.getMessageKey());

        assertEquals(INTEGRITY_CODE, codeOf(response));
    }

    @Test
    void request_ReplayedOnNewConnection_IsNotForwardedAgain() throws IOException, GeneralSecurityException {
        SealedRequest request = seal();
        exchange(request.getLine());

        exchange(request.getLine());

        assertEquals(1, core.receivedRequests());
    }

    @Test
    void request_Garbage_ReturnsPlainIntegrityError() throws IOException {
        String reply = exchange(GARBAGE_LINE);

        assertEquals(INTEGRITY_CODE, codeOf(reply));
    }

    @Test
    void assemble_AfterStartup_WipesKeystorePassword() {
        char[] stored = config.getClientChannel().getKeystorePassword().copyValue();

        assertArrayEquals(new char[stored.length], stored);
    }

    private SealedRequest seal() throws GeneralSecurityException {
        return new RequestSealer(proxyPublicKey, cipher, clock).seal(BODY);
    }

    private String exchange(String line) throws IOException {
        try (Socket socket = new Socket(LOOPBACK, listener.getLocalPort())) {
            socket.setSoTimeout(TIMEOUT_MILLIS);
            OutputStream output = socket.getOutputStream();
            output.write((line + LINE_END).getBytes(StandardCharsets.UTF_8));
            output.flush();

            return new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                    .readLine();
        }
    }

    private static int codeOf(String json) {
        return JsonParser.parseString(json).getAsJsonObject().get(CODE_FIELD).getAsInt();
    }

    private static Secret password() {
        return new Secret(TestKeystore.PASSWORD.toCharArray());
    }
}
