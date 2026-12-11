package mx.uv.fei.securevault.core.data;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;


public class DatabaseConnectionFactoryTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SQL_COUNT_ROLES = "SELECT COUNT(*) FROM roles";
    private static final String SQL_SELECT_TLS_VERSION = "SHOW SESSION STATUS LIKE 'Ssl_version'";
    private static final int COUNT_COLUMN = 1;
    private static final int STATUS_VALUE_COLUMN = 2;
    private static final String EXPECTED_ROLE_COUNT = "3";
    private static final String TLS_PREFIX = "TLS";
    private static final String SKIP_MESSAGE = "Sin SV_DB_PASSWORD: se omite la prueba con MySQL";
    private static final String UNUSED_KEYSTORE_PASSWORD = "not-used-in-database-tests";

    private static AppConfig config;

    @BeforeAll
    public static void loadConfig() throws Exception {
        String password = System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, DatabaseConnectionFactoryTest::readTestEnvironment);
    }

    @AfterAll
    public static void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void open_ValidCredentials_ReadsThreeRoles() throws Exception {
        DatabaseConnectionFactory connectionFactory = new DatabaseConnectionFactory(config);

        String roleCount = querySingleValue(connectionFactory, SQL_COUNT_ROLES, COUNT_COLUMN);

        assertEquals(EXPECTED_ROLE_COUNT, roleCount);
    }

    @Test
    public void open_ValidCredentials_UsesTlsSession() throws Exception {
        DatabaseConnectionFactory connectionFactory = new DatabaseConnectionFactory(config);

        String tlsVersion = querySingleValue(connectionFactory, SQL_SELECT_TLS_VERSION, STATUS_VALUE_COLUMN);

        assertTrue(String.valueOf(tlsVersion).startsWith(TLS_PREFIX));
    }

    private static String readTestEnvironment(String variable) {
        String value = System.getenv(variable);
        if (value == null && AppConfigLoader.KEYSTORE_PASSWORD_VARIABLE.equals(variable)) {
            value = UNUSED_KEYSTORE_PASSWORD;
        }
        if (value == null && isHmacKeyVariable(variable)) {
            value = TestProxySigner.ENCODED_KEY;
        }

        return value;
    }

    private static boolean isHmacKeyVariable(String variable) {
        return AppConfigLoader.PROXY_KEY_VARIABLE.equals(variable)
                || AppConfigLoader.SECURITY_LOG_KEY_VARIABLE.equals(variable);
    }

    private String querySingleValue(DatabaseConnectionFactory connectionFactory, String sql, int column) throws SQLException {
        String value = null;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet resultSet = statement.executeQuery()) {
            if (resultSet.next()) {
                value = resultSet.getString(column);
            }
        }

        return value;
    }
}
