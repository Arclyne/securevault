package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;

import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class TlsServerSocketFactoryTest {

    private static final int THREAD_COUNT = 1;
    private static final String WRONG_PASSWORD = "wrong-password";
    private static final String MISSING_KEYSTORE = "missing.p12";
    private static final String TLS_1_1 = "TLSv1.1";

    @TempDir
    static Path folder;

    private static Path keystorePath;

    @BeforeAll
    public static void generateKeystore() throws Exception {
        keystorePath = TestKeystore.generate(folder);
    }

    @Test
    public void create_WrongKeystorePassword_ThrowsIOException() throws Exception {
        AppConfig config = configFor(keystorePath, WRONG_PASSWORD);

        assertThrows(IOException.class, () -> TlsServerSocketFactory.create(config));
    }

    @Test
    public void create_MissingKeystore_ThrowsFileNotFoundException() throws Exception {
        AppConfig config = configFor(folder.resolve(MISSING_KEYSTORE), TestKeystore.PASSWORD);

        assertThrows(FileNotFoundException.class, () -> TlsServerSocketFactory.create(config));
    }

    @Test
    public void create_ValidKeystore_DisablesTls11() throws Exception {
        String[] enabledProtocols;
        try (SSLServerSocket serverSocket = TlsServerSocketFactory.create(configFor(keystorePath, TestKeystore.PASSWORD))) {
            enabledProtocols = serverSocket.getEnabledProtocols();
        }

        assertFalse(Arrays.asList(enabledProtocols).contains(TLS_1_1));
    }

    private AppConfig configFor(Path keystore, String keystorePassword) throws Exception {
        return new TestAppConfigBuilder().withKeystore(keystore, keystorePassword).withThreadCount(THREAD_COUNT).build();
    }
}
