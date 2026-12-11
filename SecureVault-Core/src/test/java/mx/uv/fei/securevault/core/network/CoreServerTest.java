package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.config.ConnectionLimits;
import mx.uv.fei.securevault.core.config.KeystoreSettings;
import mx.uv.fei.securevault.core.config.NetworkSettings;
import mx.uv.fei.securevault.core.config.ServerSettings;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import mx.uv.fei.securevault.core.protocol.ResponseStatus;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class CoreServerTest {

    private static final String HOST = "127.0.0.1";
    private static final int EPHEMERAL_PORT = 0;
    private static final String KEYSTORE_FILE = "test-core.p12";
    private static final String KEYSTORE_PASSWORD = "test-keystore-password";
    private static final String KEYSTORE_TYPE = "PKCS12";
    private static final String KEY_ALIAS = "securevault-core";
    private static final String DISTINGUISHED_NAME = "CN=SecureVault-Core";
    private static final String KEYTOOL_UNIX = "keytool";
    private static final String KEYTOOL_WINDOWS = "keytool.exe";
    private static final String JAVA_HOME_PROPERTY = "java.home";
    private static final String BIN_FOLDER = "bin";
    private static final String CLIENT_PROTOCOL = "TLS";
    private static final int THREAD_COUNT = 2;
    private static final int MAX_LINE_BYTES = 1024;
    private static final int OVERSIZED_LINE_BYTES = 2048;
    private static final int READ_TIMEOUT_MILLIS = 5000;
    private static final int KEYTOOL_SUCCESS = 0;
    private static final char FILLER = 'x';
    private static final String PING_REQUEST = "{\"action\":\"PING\"}";
    private static final String LINE_FEED = "\n";
    private static final List<String> MODERN_PROTOCOLS =
            Arrays.asList(TlsServerSocketFactory.TLS_1_3, TlsServerSocketFactory.TLS_1_2);

    @TempDir
    static Path folder;

    private static Path keystorePath;
    private static CoreServer server;

    @BeforeAll
    public static void startServer() throws Exception {
        Path keytool = findKeytool();
        assumeTrue(Files.isRegularFile(keytool), "Sin keytool en la JVM: se omite la prueba TLS");
        keystorePath = folder.resolve(KEYSTORE_FILE);
        generateKeystore(keytool);
        server = CoreServer.open(testSettings());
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
        assertEquals(ResponseStatus.ERROR.name(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void serve_TlsClient_NegotiatesModernProtocol() throws Exception {
        String protocol;
        try (SSLSocket socket = connect()) {
            socket.startHandshake();
            protocol = socket.getSession().getProtocol();
        }

        assertTrue(MODERN_PROTOCOLS.contains(protocol));
    }

    private static Path findKeytool() {
        Path binFolder = Paths.get(System.getProperty(JAVA_HOME_PROPERTY), BIN_FOLDER);
        Path keytool = binFolder.resolve(KEYTOOL_UNIX);
        if (!Files.isRegularFile(keytool)) {
            keytool = binFolder.resolve(KEYTOOL_WINDOWS);
        }

        return keytool;
    }

    private static void generateKeystore(Path keytool) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", KEY_ALIAS,
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "1", "-storetype", KEYSTORE_TYPE,
                "-keystore", keystorePath.toString(), "-storepass", KEYSTORE_PASSWORD,
                "-keypass", KEYSTORE_PASSWORD, "-dname", DISTINGUISHED_NAME)
                .redirectErrorStream(true)
                .start();
        drain(process.getInputStream());
        assumeTrue(process.waitFor() == KEYTOOL_SUCCESS, "keytool no pudo generar el keystore de prueba");
    }

    private static void drain(InputStream output) throws IOException {
        byte[] buffer = new byte[MAX_LINE_BYTES];
        int read = output.read(buffer);
        while (read >= 0) {
            read = output.read(buffer);
        }
    }

    private static ServerSettings testSettings() {
        NetworkSettings network = new NetworkSettings(HOST, EPHEMERAL_PORT);
        KeystoreSettings keystore = new KeystoreSettings(keystorePath.toString(), KEYSTORE_PASSWORD.toCharArray());
        ConnectionLimits limits = new ConnectionLimits(THREAD_COUNT, MAX_LINE_BYTES, READ_TIMEOUT_MILLIS);

        return new ServerSettings(network, keystore, limits);
    }

    private SSLSocket connect() throws IOException, GeneralSecurityException {
        KeyStore trustStore = KeyStore.getInstance(KEYSTORE_TYPE);
        try (InputStream input = Files.newInputStream(keystorePath)) {
            trustStore.load(input, KEYSTORE_PASSWORD.toCharArray());
        }
        TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        SSLContext context = SSLContext.getInstance(CLIENT_PROTOCOL);
        context.init(null, trustManagerFactory.getTrustManagers(), null);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(HOST, server.getLocalPort());
        socket.setSoTimeout(READ_TIMEOUT_MILLIS);

        return socket;
    }

    private String exchange(String requestLine) throws IOException, GeneralSecurityException {
        String responseLine;
        try (SSLSocket socket = connect()) {
            OutputStream output = socket.getOutputStream();
            output.write((requestLine + LINE_FEED).getBytes(StandardCharsets.UTF_8));
            output.flush();
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            responseLine = reader.readLine();
        }

        return responseLine;
    }
}
