package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Path;

import javax.net.ssl.SSLSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.security.Secret;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class CoreServerLimitsTest {

    private static final int EPHEMERAL_PORT = 0;
    private static final int ONE_THREAD = 1;
    private static final int TWO_THREADS = 2;
    private static final int MAX_LINE_BYTES = 1024;
    private static final int SHORT_TIMEOUT_MILLIS = 1000;
    private static final int LONG_TIMEOUT_MILLIS = 60000;
    private static final int SLOW_BYTE_COUNT = 12;
    private static final long SLOW_BYTE_DELAY_MILLIS = 250L;
    private static final int QUICK_CHECK_MILLIS = 400;
    private static final String SLOW_BYTE = "x";
    private static final String UNUSED_DATABASE_URL = "jdbc:mysql://127.0.0.1:3306/securevault";
    private static final String UNUSED_DATABASE_USER = "securevault_app";
    private static final String UNUSED_DATABASE_PASSWORD = "not-used-in-server-tests";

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
    public void stop_ClientConnected_RefusesNewConnections() throws Exception {
        startServer(configFor(TWO_THREADS, SHORT_TIMEOUT_MILLIS, LONG_TIMEOUT_MILLIS));
        int port = server.getLocalPort();
        try (SSLSocket socket = connect()) {
            socket.startHandshake();
            server.stop();
        }

        assertThrows(IOException.class, () -> new Socket(TestTlsClient.HOST, port).close());
    }

    private void startServer(AppConfig config) throws TlsSetupException {
        server = CoreServer.open(config);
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

    private AppConfig configFor(int threadCount, int requestTimeoutMillis, int connectionLifetimeMillis) {
        return new AppConfig(TestTlsClient.HOST, EPHEMERAL_PORT, keystorePath.toString(),
                new Secret(TestKeystore.PASSWORD.toCharArray()), threadCount, MAX_LINE_BYTES, requestTimeoutMillis,
                connectionLifetimeMillis, UNUSED_DATABASE_URL, UNUSED_DATABASE_USER,
                new Secret(UNUSED_DATABASE_PASSWORD.toCharArray()));
    }
}
