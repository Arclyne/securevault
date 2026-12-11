package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import mx.uv.fei.securevault.core.security.Secret;
import org.junit.jupiter.api.Test;


public class AppConfigTest {

    private static final String HOST = "127.0.0.1";
    private static final int PORT = 9443;
    private static final String KEYSTORE = "core.p12";
    private static final int THREAD_COUNT = 16;
    private static final int MAX_LINE_BYTES = 65536;
    private static final int REQUEST_TIMEOUT_MILLIS = 30000;
    private static final int CONNECTION_LIFETIME_MILLIS = 600000;
    private static final String DATABASE_URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String DATABASE_USER = "securevault_app";
    private static final String DATABASE_PASSWORD = "secret";
    private static final String KEYSTORE_PASSWORD = "keystore-secret";

    @Test
    public void clearSecrets_StoredPasswords_ZeroesDatabasePassword() {
        AppConfig config = newConfig();

        config.clearSecrets();

        assertArrayEquals(new char[DATABASE_PASSWORD.length()], config.getDatabasePassword().copyValue());
    }

    @Test
    public void clearSecrets_StoredPasswords_ZeroesKeystorePassword() {
        AppConfig config = newConfig();

        config.clearSecrets();

        assertArrayEquals(new char[KEYSTORE_PASSWORD.length()], config.getKeystorePassword().copyValue());
    }

    @Test
    public void wipeKeystorePassword_StoredPasswords_KeepsDatabasePassword() {
        AppConfig config = newConfig();

        config.getKeystorePassword().wipe();

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.getDatabasePassword().copyValue());
    }

    private AppConfig newConfig() {
        return new AppConfig(HOST, PORT, KEYSTORE, new Secret(KEYSTORE_PASSWORD.toCharArray()), THREAD_COUNT,
                MAX_LINE_BYTES, REQUEST_TIMEOUT_MILLIS, CONNECTION_LIFETIME_MILLIS, DATABASE_URL, DATABASE_USER,
                new Secret(DATABASE_PASSWORD.toCharArray()));
    }
}
