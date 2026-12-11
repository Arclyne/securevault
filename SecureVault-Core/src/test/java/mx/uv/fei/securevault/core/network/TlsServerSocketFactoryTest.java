package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.Arrays;

import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.security.Secret;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class TlsServerSocketFactoryTest {

    private static final int EPHEMERAL_PORT = 0;
    private static final int THREAD_COUNT = 1;
    private static final int MAX_LINE_BYTES = 1024;
    private static final int REQUEST_TIMEOUT_MILLIS = 5000;
    private static final int CONNECTION_LIFETIME_MILLIS = 60000;
    private static final String WRONG_PASSWORD = "wrong-password";
    private static final String MISSING_KEYSTORE = "missing.p12";
    private static final String TLS_1_1 = "TLSv1.1";
    private static final String UNUSED_DATABASE_URL = "jdbc:mysql://127.0.0.1:3306/securevault";
    private static final String UNUSED_DATABASE_USER = "securevault_app";
    private static final String UNUSED_DATABASE_PASSWORD = "not-used-in-tls-tests";

    @TempDir
    static Path folder;

    private static Path keystorePath;

    @BeforeAll
    public static void generateKeystore() throws Exception {
        keystorePath = TestKeystore.generate(folder);
    }

    @Test
    public void create_WrongKeystorePassword_ThrowsTlsSetupException() {
        AppConfig config = configFor(keystorePath, WRONG_PASSWORD);

        assertThrows(TlsSetupException.class, () -> TlsServerSocketFactory.create(config));
    }

    @Test
    public void create_MissingKeystore_ThrowsTlsSetupException() {
        AppConfig config = configFor(folder.resolve(MISSING_KEYSTORE), TestKeystore.PASSWORD);

        assertThrows(TlsSetupException.class, () -> TlsServerSocketFactory.create(config));
    }

    @Test
    public void create_ValidKeystore_DisablesTls11() throws Exception {
        String[] enabledProtocols;
        try (SSLServerSocket serverSocket = TlsServerSocketFactory.create(configFor(keystorePath, TestKeystore.PASSWORD))) {
            enabledProtocols = serverSocket.getEnabledProtocols();
        }

        assertFalse(Arrays.asList(enabledProtocols).contains(TLS_1_1));
    }

    private AppConfig configFor(Path keystore, String keystorePassword) {
        return new AppConfig(TestTlsClient.HOST, EPHEMERAL_PORT, keystore.toString(),
                new Secret(keystorePassword.toCharArray()), THREAD_COUNT, MAX_LINE_BYTES, REQUEST_TIMEOUT_MILLIS,
                CONNECTION_LIFETIME_MILLIS, UNUSED_DATABASE_URL, UNUSED_DATABASE_USER,
                new Secret(UNUSED_DATABASE_PASSWORD.toCharArray()));
    }
}
