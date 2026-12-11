package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import org.junit.jupiter.api.Test;


public class AppConfigTest {

    private static final String DATABASE_PASSWORD = "secret";
    private static final String KEYSTORE_PASSWORD = "keystore-secret";

    @Test
    public void clearSecrets_StoredPasswords_ZeroesDatabasePassword() throws Exception {
        AppConfig config = new TestAppConfigBuilder().build();

        config.clearSecrets();

        assertArrayEquals(new char[DATABASE_PASSWORD.length()], config.getDatabasePassword().copyValue());
    }

    @Test
    public void clearSecrets_StoredPasswords_ZeroesKeystorePassword() throws Exception {
        AppConfig config = new TestAppConfigBuilder().build();

        config.clearSecrets();

        assertArrayEquals(new char[KEYSTORE_PASSWORD.length()], config.getKeystorePassword().copyValue());
    }

    @Test
    public void wipeKeystorePassword_StoredPasswords_KeepsDatabasePassword() throws Exception {
        AppConfig config = new TestAppConfigBuilder().build();

        config.getKeystorePassword().wipe();

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.getDatabasePassword().copyValue());
    }
}
