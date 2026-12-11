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
import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
import mx.uv.fei.securevault.core.protocol.AuditServices;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;
import mx.uv.fei.securevault.core.protocol.FixedIntegrityChecker;
import mx.uv.fei.securevault.core.protocol.InMemoryAuditViewer;
import mx.uv.fei.securevault.core.protocol.PingHandler;
import mx.uv.fei.securevault.core.protocol.RecordingAuditTrail;
import mx.uv.fei.securevault.core.protocol.ResponseFactory;
import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class CoreServerTest {

    private static final int OVERSIZED_LINE_BYTES = 2048;
    private static final char FILLER = 'x';
    private static final String LINE_FEED = "\n";
    private static final String UNSIGNED_PING_REQUEST = "{\"action\":\"PING\"}";
    private static final List<String> MODERN_PROTOCOLS =
            Arrays.asList(TlsServerSocketFactory.TLS_1_3, TlsServerSocketFactory.TLS_1_2);

    @TempDir
    static Path folder;

    private static Path keystorePath;
    private static CoreServer server;
    private static RecordingAuditTrail auditTrail;

    @BeforeAll
    public static void startServer() throws Exception {
        keystorePath = TestKeystore.generate(folder);
        auditTrail = new RecordingAuditTrail();
        server = CoreServer.open(testConfig(), new AuditServices(auditTrail, new InMemoryAuditViewer(),
                new FixedIntegrityChecker()));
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
        String responseLine = exchange(TestProxySigner.lineFor(TestProxySigner.PING_BODY));

        JsonObject response = JsonParser.parseString(responseLine).getAsJsonObject();
        assertEquals(PingHandler.PONG_MESSAGE, response.getAsJsonObject(ResponseFactory.DATA_FIELD).get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void serve_UnsignedPing_RecordsClientIpWithoutPort() throws Exception {
        exchange(UNSIGNED_PING_REQUEST);

        assertTrue(auditTrail.getSourceIps().contains(TestTlsClient.HOST));
    }

    @Test
    public void serve_UnsignedPing_RespondsIntegrityCode() throws Exception {
        String responseLine = exchange(UNSIGNED_PING_REQUEST);

        JsonObject response = JsonParser.parseString(responseLine).getAsJsonObject();
        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void serve_UnsignedPing_ClosesConnection() throws Exception {
        boolean closed;
        try (SSLSocket socket = TestTlsClient.connect(keystorePath, server.getLocalPort())) {
            TestTlsClient.send(socket, UNSIGNED_PING_REQUEST + LINE_FEED);
            readResponseLine(socket);

            closed = TestTlsClient.isClosedByServer(socket);
        }

        assertTrue(closed);
    }

    @Test
    public void serve_OversizedLine_RespondsError() throws Exception {
        char[] oversized = new char[OVERSIZED_LINE_BYTES];
        Arrays.fill(oversized, FILLER);

        String responseLine = exchange(new String(oversized));

        JsonObject response = JsonParser.parseString(responseLine).getAsJsonObject();
        assertEquals(ErrorCategory.INVALID_INPUT.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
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

    private static AppConfig testConfig() throws Exception {
        return new TestAppConfigBuilder().withKeystore(keystorePath, TestKeystore.PASSWORD).build();
    }

    private String exchange(String requestLine) throws Exception {
        String responseLine;
        try (SSLSocket socket = TestTlsClient.connect(keystorePath, server.getLocalPort())) {
            responseLine = TestTlsClient.exchange(socket, requestLine);
        }

        return responseLine;
    }

    private void readResponseLine(SSLSocket socket) throws Exception {
        int current = socket.getInputStream().read();
        while (current >= 0 && current != LINE_FEED.charAt(0)) {
            current = socket.getInputStream().read();
        }
    }
}
