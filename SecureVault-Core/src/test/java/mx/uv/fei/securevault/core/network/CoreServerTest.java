package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.SSLSocket;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import mx.uv.fei.securevault.core.protocol.ResponseStatus;
import mx.uv.fei.securevault.core.security.Secret;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class CoreServerTest {

    private static final int EPHEMERAL_PORT = 0;
    private static final int THREAD_COUNT = 2;
    private static final int MAX_LINE_BYTES = 1024;
    private static final int OVERSIZED_LINE_BYTES = 2048;
    private static final int REQUEST_TIMEOUT_MILLIS = 5000;
    private static final int CONNECTION_LIFETIME_MILLIS = 60000;
    private static final String UNUSED_DATABASE_URL = "jdbc:mysql://127.0.0.1:3306/securevault";
    private static final String UNUSED_DATABASE_USER = "securevault_app";
    private static final String UNUSED_DATABASE_PASSWORD = "not-used-in-server-tests";
    private static final char FILLER = 'x';
    private static final String PING_REQUEST = "{\"action\":\"PING\"}";
    private static final List<String> MODERN_PROTOCOLS =
            Arrays.asList(TlsServerSocketFactory.TLS_1_3, TlsServerSocketFactory.TLS_1_2);

    @TempDir
    static Path folder;

    private static Path keystorePath;
    private static CoreServer server;

    @BeforeAll
    public static void startServer() throws Exception {
        keystorePath = TestKeystore.generate(folder);
        server = CoreServer.open(testConfig());
        Thread serverThread = new Thread(server::serve);
        serverThread.setDaemon(true);
        serverThread.start();
    }

    @AfterAll
    public static void stopServer() {
        if (server != null) {
            server.stop();
        }
    }

    @Test
    public void serve_PingRequest_RespondsPong() throws Exception {
        String responseLine = exchange(PING_REQUEST);

        JsonObject response = JsonParser.parseString(responseLine).getAsJsonObject();
        assertEquals(RequestHandler.PONG_MESSAGE, response.get(RequestHandler.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void serve_OversizedLine_RespondsError() throws Exception {
        char[] oversized = new char[OVERSIZED_LINE_BYTES];
        Arrays.fill(oversized, FILLER);

        String responseLine = exchange(new String(oversized));

        JsonObject response = JsonParser.parseString(responseLine).getAsJsonObject();
        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void serve_TlsClient_NegotiatesModernProtocol() throws Exception {
        String protocol;
        try (SSLSocket socket = TestTlsClient.connect(keystorePath, server.getLocalPort())) {
            socket.startHandshake();
            protocol = socket.getSession().getProtocol();
        }

        assertTrue(MODERN_PROTOCOLS.contains(protocol));
    }

    private static AppConfig testConfig() {
        return new AppConfig(TestTlsClient.HOST, EPHEMERAL_PORT, keystorePath.toString(),
                new Secret(TestKeystore.PASSWORD.toCharArray()), THREAD_COUNT, MAX_LINE_BYTES,
                REQUEST_TIMEOUT_MILLIS, CONNECTION_LIFETIME_MILLIS, UNUSED_DATABASE_URL, UNUSED_DATABASE_USER,
                new Secret(UNUSED_DATABASE_PASSWORD.toCharArray()));
    }

    private String exchange(String requestLine) throws Exception {
        String responseLine;
        try (SSLSocket socket = TestTlsClient.connect(keystorePath, server.getLocalPort())) {
            responseLine = TestTlsClient.exchange(socket, requestLine);
        }

        return responseLine;
    }
}
