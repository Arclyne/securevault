package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class UserPrivilegesDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD is not set: skipping the MySQL test";
    private static final String SEEDED_USER = "operador1";
    private static final String SQL_UPDATE_PUBLIC_KEY = "UPDATE usuarios SET llave_publica = ? WHERE usuario = ?";
    private static final int KEY_PARAMETER = 1;
    private static final int USERNAME_PARAMETER = 2;
    private static final int COLUMN_DENIED_ERROR = 1143;
    private static final byte[] PUBLIC_KEY = {1, 2, 3, 4};

    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;

    @BeforeEach
    public void openDatabase() throws Exception {
        String password = System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
    }

    @AfterEach
    public void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void updatePublicKey_ApplicationUser_IsDenied() {
        assertEquals(COLUMN_DENIED_ERROR, errorCodeOfUpdate());
    }

    private int errorCodeOfUpdate() {
        SQLException failure = assertThrows(SQLException.class, this::updatePublicKey);

        return failure.getErrorCode();
    }

    private void updatePublicKey() throws SQLException {
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_UPDATE_PUBLIC_KEY)) {
            statement.setBytes(KEY_PARAMETER, PUBLIC_KEY);
            statement.setString(USERNAME_PARAMETER, SEEDED_USER);
            statement.executeUpdate();
        }
    }
}
