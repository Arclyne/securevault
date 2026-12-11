package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.util.Arrays;

import org.junit.jupiter.api.Test;


public class AppConfigTest {

    private static final String HOST = "127.0.0.1";
    private static final int PORT = 9443;
    private static final String KEYSTORE = "core.p12";
    private static final int THREAD_COUNT = 16;
    private static final int MAX_LINE_BYTES = 65536;
    private static final int READ_TIMEOUT_MILLIS = 30000;
    private static final String DATABASE_URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String DATABASE_USER = "securevault_app";
    private static final String DATABASE_PASSWORD = "secret";
    private static final String KEYSTORE_PASSWORD = "keystore-secret";
    private static final char FILLER = 'x';
    private static final char CLEARED_CHARACTER = '\0';

    @Test
    public void clearSecrets_StoredPasswords_ZeroesDatabasePassword() {
        AppConfig config = newConfig(KEYSTORE_PASSWORD.toCharArray(), DATABASE_PASSWORD.toCharArray());

        config.clearSecrets();

        assertArrayEquals(new char[DATABASE_PASSWORD.length()], config.copyDatabasePassword());
    }

    @Test
    public void clearSecrets_StoredPasswords_ZeroesKeystorePassword() {
        AppConfig config = newConfig(KEYSTORE_PASSWORD.toCharArray(), DATABASE_PASSWORD.toCharArray());

        config.clearSecrets();

        assertArrayEquals(new char[KEYSTORE_PASSWORD.length()], config.copyKeystorePassword());
    }

    @Test
    public void clearKeystorePassword_StoredPasswords_ZeroesKeystorePassword() {
        AppConfig config = newConfig(KEYSTORE_PASSWORD.toCharArray(), DATABASE_PASSWORD.toCharArray());

        config.clearKeystorePassword();

        assertArrayEquals(new char[KEYSTORE_PASSWORD.length()], config.copyKeystorePassword());
    }

    @Test
    public void clearKeystorePassword_StoredPasswords_KeepsDatabasePassword() {
        AppConfig config = newConfig(KEYSTORE_PASSWORD.toCharArray(), DATABASE_PASSWORD.toCharArray());

        config.clearKeystorePassword();

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    @Test
    public void copyDatabasePassword_CopyModified_KeepsStoredPassword() {
        AppConfig config = newConfig(KEYSTORE_PASSWORD.toCharArray(), DATABASE_PASSWORD.toCharArray());
        char[] copy = config.copyDatabasePassword();

        Arrays.fill(copy, FILLER);

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    @Test
    public void constructor_SourcePasswordCleared_KeepsOwnCopy() {
        char[] databaseSource = DATABASE_PASSWORD.toCharArray();
        AppConfig config = newConfig(KEYSTORE_PASSWORD.toCharArray(), databaseSource);

        Arrays.fill(databaseSource, CLEARED_CHARACTER);

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    private AppConfig newConfig(char[] keystorePassword, char[] databasePassword) {
        return new AppConfig(HOST, PORT, KEYSTORE, keystorePassword, THREAD_COUNT, MAX_LINE_BYTES,
                READ_TIMEOUT_MILLIS, DATABASE_URL, DATABASE_USER, databasePassword);
    }
}
