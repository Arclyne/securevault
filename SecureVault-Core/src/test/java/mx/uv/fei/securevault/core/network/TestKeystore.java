package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;


final class TestKeystore {

    static final String PASSWORD = "test-keystore-password";
    static final String TYPE = "PKCS12";
    private static final String FILE_NAME = "test-core.p12";
    private static final String KEY_ALIAS = "securevault-core";
    private static final String KEY_ALGORITHM = "RSA";
    private static final String KEY_SIZE = "2048";
    private static final String VALIDITY_DAYS = "1";
    private static final String DISTINGUISHED_NAME = "CN=SecureVault-Core";
    private static final String GENERATE_OPTION = "-genkeypair";
    private static final String ALIAS_OPTION = "-alias";
    private static final String ALGORITHM_OPTION = "-keyalg";
    private static final String SIZE_OPTION = "-keysize";
    private static final String VALIDITY_OPTION = "-validity";
    private static final String STORE_TYPE_OPTION = "-storetype";
    private static final String KEYSTORE_OPTION = "-keystore";
    private static final String STORE_PASSWORD_OPTION = "-storepass";
    private static final String KEY_PASSWORD_OPTION = "-keypass";
    private static final String NAME_OPTION = "-dname";
    private static final String KEYTOOL_UNIX = "keytool";
    private static final String KEYTOOL_WINDOWS = "keytool.exe";
    private static final String JAVA_HOME_PROPERTY = "java.home";
    private static final String BIN_FOLDER = "bin";
    private static final int KEYTOOL_SUCCESS = 0;
    private static final int DRAIN_BUFFER_BYTES = 1024;

    private TestKeystore() {
    }

    static Path generate(Path folder) throws IOException, InterruptedException {
        Path keytool = findKeytool();
        assumeTrue(Files.isRegularFile(keytool), "Sin keytool en la JVM: se omite la prueba TLS");
        Path keystorePath = folder.resolve(FILE_NAME);
        Process process = new ProcessBuilder(keytool.toString(), GENERATE_OPTION, ALIAS_OPTION, KEY_ALIAS,
                ALGORITHM_OPTION, KEY_ALGORITHM, SIZE_OPTION, KEY_SIZE, VALIDITY_OPTION, VALIDITY_DAYS,
                STORE_TYPE_OPTION, TYPE, KEYSTORE_OPTION, keystorePath.toString(), STORE_PASSWORD_OPTION, PASSWORD,
                KEY_PASSWORD_OPTION, PASSWORD, NAME_OPTION, DISTINGUISHED_NAME)
                .redirectErrorStream(true)
                .start();
        drain(process.getInputStream());
        assumeTrue(process.waitFor() == KEYTOOL_SUCCESS, "keytool no pudo generar el keystore de prueba");

        return keystorePath;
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
