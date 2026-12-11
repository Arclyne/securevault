package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.net.ssl.SSLSocket;

import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.LineLimits;
import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
import mx.uv.fei.securevault.core.protocol.AuditServices;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;
import mx.uv.fei.securevault.core.protocol.FixedIntegrityChecker;
import mx.uv.fei.securevault.core.protocol.InMemoryAuditViewer;
import mx.uv.fei.securevault.core.protocol.RecordingAuditTrail;
import mx.uv.fei.securevault.core.protocol.ResponseFactory;
import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class CoreServerLimitsTest {

    private static final int ONE_THREAD = 1;
    private static final int TWO_THREADS = 2;
    private static final int SHORT_TIMEOUT_MILLIS = 1000;
    private static final int LONG_TIMEOUT_MILLIS = 60000;
    private static final int SLOW_BYTE_COUNT = 12;
    private static final long SLOW_BYTE_DELAY_MILLIS = 250L;
    private static final int QUICK_CHECK_MILLIS = 400;
    private static final String SLOW_BYTE = "x";
    private static final int BYTES_PER_MEBIBYTE = 1024 * 1024;
    private static final int MAX_LINE_BYTES = 3 * BYTES_PER_MEBIBYTE;
    private static final int LARGE_LINE_THRESHOLD_BYTES = 64 * 1024;
    private static final int ENCODED_DOCUMENT_CHARS = 2796204;
    private static final String DOCUMENT_PING_PREFIX = "{\"action\":\"PING\",\"document\":\"";
    private static final String DOCUMENT_PING_SUFFIX = "\"}";
    private static final String STATUS_OK = "OK";
    private static final int HELD_LINE_BYTES = 2 * LARGE_LINE_THRESHOLD_BYTES;
    private static final int ONE_LARGE_REQUEST = 1;
    private static final int UPLOAD_TIMEOUT_MILLIS = 30000;
    private static final long PERMIT_SETTLE_MILLIS = 300L;
    private static final char FILLER = 'A';

    @TempDir
    static Path folder;

    private static Path keystorePath;

    private CoreServer server;

    @BeforeAll
    public static void generateKeystore() throws Exception {
        keystorePath = TestKeystore.generate(folder);
    }

    @AfterEach
    public void stopServer() {
        if (server != null) {
            server.stop();
        }
    }

    @Test
    public void serve_IdleClient_ClosesConnection() throws Exception {
        startServer(configFor(TWO_THREADS, SHORT_TIMEOUT_MILLIS, LONG_TIMEOUT_MILLIS));
        boolean closed;
        try (SSLSocket socket = connect()) {
            socket.startHandshake();

            closed = TestTlsClient.isClosedByServer(socket);
        }

        assertTrue(closed);
    }

    @Test
    public void serve_SlowClient_ClosesConnectionAtRequestDeadline() throws Exception {
        startServer(configFor(TWO_THREADS, SHORT_TIMEOUT_MILLIS, LONG_TIMEOUT_MILLIS));
        boolean closed;
        try (SSLSocket socket = connect()) {
            sendSlowly(socket);
            socket.setSoTimeout(QUICK_CHECK_MILLIS);

            closed = TestTlsClient.isClosedByServer(socket);
        }

        assertTrue(closed);
    }

    @Test
    public void serve_ConnectionLifetimeReached_ClosesConnection() throws Exception {
        startServer(configFor(TWO_THREADS, LONG_TIMEOUT_MILLIS, SHORT_TIMEOUT_MILLIS));
        boolean closed;
        try (SSLSocket socket = connect()) {
            socket.startHandshake();

            closed = TestTlsClient.isClosedByServer(socket);
        }

        assertTrue(closed);
    }

    @Test
    public void serve_WorkersAndQueueFull_RejectsExtraConnection() throws Exception {
        startServer(configFor(ONE_THREAD, LONG_TIMEOUT_MILLIS, LONG_TIMEOUT_MILLIS));
        try (SSLSocket active = connect(); SSLSocket queued = connect(); SSLSocket extra = connect()) {
            active.startHandshake();

            assertThrows(IOException.class, extra::startHandshake);
        }
    }

    @Test
    public void serve_SignedRequestWithTwoMebibyteDocument_AnswersOk() throws Exception {
        startServer(largeLineConfig());
        String response;
        try (SSLSocket socket = connect()) {
            response = TestTlsClient.exchange(socket, documentPing(ENCODED_DOCUMENT_CHARS));
        }

        assertEquals(STATUS_OK, statusOf(response));
    }

    @Test
    public void serve_LargeRequestAnswered_ReleasesPermitForNextConnection() throws Exception {
        startServer(largeLineConfig());
        try (SSLSocket first = connect()) {
            TestTlsClient.exchange(first, documentPing(HELD_LINE_BYTES));
        }
        String response;
        try (SSLSocket second = connect()) {
            response = TestTlsClient.exchange(second, documentPing(HELD_LINE_BYTES));
        }

        assertEquals(STATUS_OK, statusOf(response));
    }

    @Test
    public void serve_PermitHeldByAnotherConnection_AnswersWithInternalCode() throws Exception {
        startServer(largeLineConfig());
        String response;
        try (SSLSocket holder = connect(); SSLSocket waiting = connect()) {
            TestTlsClient.send(holder, filler(HELD_LINE_BYTES));
            Thread.sleep(PERMIT_SETTLE_MILLIS);

            response = TestTlsClient.exchange(waiting, filler(HELD_LINE_BYTES));
        }

        assertEquals(ErrorCategory.INTERNAL.getCode(), codeOf(response));
    }

    @Test
    public void stop_ClientConnected_RefusesNewConnections() throws Exception {
        startServer(configFor(TWO_THREADS, SHORT_TIMEOUT_MILLIS, LONG_TIMEOUT_MILLIS));
        int port = server.getLocalPort();
        try (SSLSocket socket = connect()) {
            socket.startHandshake();
            server.stop();
        }

        assertThrows(IOException.class, () -> new Socket(TestTlsClient.HOST, port).close());
    }

    private void startServer(AppConfig config) throws IOException, GeneralSecurityException {
        server = CoreServer.open(config, new AuditServices(new RecordingAuditTrail(), new InMemoryAuditViewer(),
                new FixedIntegrityChecker()));
        Thread serverThread = new Thread(server::serve);
        serverThread.setDaemon(true);
        serverThread.start();
    }

    private SSLSocket connect() throws Exception {
        return TestTlsClient.connect(keystorePath, server.getLocalPort());
    }

    private void sendSlowly(SSLSocket socket) throws InterruptedException {
        boolean writable = true;
        for (int index = 0; index < SLOW_BYTE_COUNT && writable; index++) {
            writable = trySend(socket);
            Thread.sleep(SLOW_BYTE_DELAY_MILLIS);
        }
    }

    private boolean trySend(SSLSocket socket) {
        boolean sent;
        try {
            TestTlsClient.send(socket, SLOW_BYTE);
            sent = true;
        } catch (IOException e) {
            sent = false;
        }

        return sent;
    }

    private AppConfig largeLineConfig() throws Exception {
        return new TestAppConfigBuilder().withKeystore(keystorePath, TestKeystore.PASSWORD)
                .withThreadCount(TWO_THREADS)
                .withRequestTimeoutMillis(UPLOAD_TIMEOUT_MILLIS)
                .withLineLimits(new LineLimits(MAX_LINE_BYTES, LARGE_LINE_THRESHOLD_BYTES))
                .withMaxLargeRequests(ONE_LARGE_REQUEST)
                .build();
    }

    private String filler(int length) {
        char[] characters = new char[length];
        Arrays.fill(characters, FILLER);

        return new String(characters);
    }

    private String documentPing(int encodedLength) throws GeneralSecurityException {
        return TestProxySigner.lineFor(DOCUMENT_PING_PREFIX + filler(encodedLength) + DOCUMENT_PING_SUFFIX);
    }

    private String statusOf(String response) {
        return JsonParser.parseString(response).getAsJsonObject().get(ResponseFactory.STATUS_FIELD).getAsString();
    }

    private int codeOf(String response) {
        return JsonParser.parseString(response).getAsJsonObject().get(ResponseFactory.CODE_FIELD).getAsInt();
    }

    private AppConfig configFor(int threadCount, int requestTimeoutMillis, int connectionLifetimeMillis)
            throws Exception {
        return new TestAppConfigBuilder().withKeystore(keystorePath, TestKeystore.PASSWORD)
                .withThreadCount(threadCount)
                .withRequestTimeoutMillis(requestTimeoutMillis)
                .withConnectionLifetimeMillis(connectionLifetimeMillis)
                .build();
    }
}
