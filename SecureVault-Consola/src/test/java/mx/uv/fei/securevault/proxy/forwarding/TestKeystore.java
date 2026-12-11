package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;


final class TestKeystore {

    static final String PASSWORD = "test-keystore-password";
    static final String TYPE = "PKCS12";
    private static final String KEY_ALIAS = "securevault-core";
    private static final String DISTINGUISHED_NAME = "CN=SecureVault-Core";
    private static final String JAVA_HOME_PROPERTY = "java.home";
    private static final String BIN_FOLDER = "bin";
    private static final String KEYTOOL_UNIX = "keytool";
    private static final String KEYTOOL_WINDOWS = "keytool.exe";
    private static final int KEYTOOL_SUCCESS = 0;
    private static final int DRAIN_BUFFER_BYTES = 1024;

    private TestKeystore() {
    }

    static Path generate(Path folder, String fileName) throws IOException, InterruptedException {
        Path keytool = findKeytool();
        assumeTrue(Files.isRegularFile(keytool), "Sin keytool en la JVM: se omite la prueba TLS");
        Path keystorePath = folder.resolve(fileName);
        Process process = new ProcessBuilder(keytool.toString(), "-genkeypair", "-alias", KEY_ALIAS,
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "1", "-storetype", TYPE,
                "-keystore", keystorePath.toString(), "-storepass", PASSWORD, "-keypass", PASSWORD,
                "-dname", DISTINGUISHED_NAME)
                .redirectErrorStream(true)
                .start();
        drain(process.getInputStream());
        assumeTrue(process.waitFor() == KEYTOOL_SUCCESS, "keytool no pudo generar el keystore de prueba");

        return keystorePath;
    }

    static Path exportTrustStore(Path keystorePath, Path trustStorePath)
            throws IOException, GeneralSecurityException {
        KeyStore keyStore = read(keystorePath);
        KeyStore trustStore = KeyStore.getInstance(TYPE);
        trustStore.load(null, null);
        trustStore.setCertificateEntry(KEY_ALIAS, keyStore.getCertificate(KEY_ALIAS));
        try (OutputStream output = Files.newOutputStream(trustStorePath)) {
            trustStore.store(output, PASSWORD.toCharArray());
        }

        return trustStorePath;
    }

    static KeyStore read(Path storePath) throws IOException, GeneralSecurityException {
        KeyStore store = KeyStore.getInstance(TYPE);
        try (InputStream input = Files.newInputStream(storePath)) {
            store.load(input, PASSWORD.toCharArray());
        }

        return store;
    }

    private static Path findKeytool() {
        Path binFolder = Paths.get(System.getProperty(JAVA_HOME_PROPERTY), BIN_FOLDER);
        Path keytool = binFolder.resolve(KEYTOOL_UNIX);
        if (!Files.isRegularFile(keytool)) {
            keytool = binFolder.resolve(KEYTOOL_WINDOWS);
        }

        return keytool;
    }

    private static void drain(InputStream output) throws IOException {
        byte[] buffer = new byte[DRAIN_BUFFER_BYTES];
        int read = output.read(buffer);
        while (read >= 0) {
            read = output.read(buffer);
        }
    }
}
