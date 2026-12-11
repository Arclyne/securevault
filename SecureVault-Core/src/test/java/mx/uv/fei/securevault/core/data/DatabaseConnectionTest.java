package mx.uv.fei.securevault.core.data;

import mx.uv.fei.securevault.core.config.AppConfig;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class DatabaseConnectionTest {

    private static AppConfig config;

    @BeforeAll
    static void loadConfig() throws Exception {
        String password = System.getenv(AppConfig.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), "Sin SV_DB_PASSWORD: se omite la prueba con MySQL");
        config = AppConfig.load("config.properties");
    }

    @AfterAll
    static void clear() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    void databaseHasThreeRoles() throws Exception {
        try (Connection connection = new DatabaseConnection(config).open();
             PreparedStatement query = connection.prepareStatement("SELECT COUNT(*) FROM roles");
             ResultSet result = query.executeQuery()) {
            assertTrue(result.next());
            assertEquals(3, result.getInt(1));
        }
    }

    @Test
    void sessionIsEncryptedWithTls() throws Exception {
        try (Connection connection = new DatabaseConnection(config).open();
             PreparedStatement query = connection.prepareStatement("SHOW SESSION STATUS LIKE 'Ssl_version'");
             ResultSet result = query.executeQuery()) {
            assertTrue(result.next());
            String version = result.getString(2);
            assertTrue(version != null && version.startsWith("TLS"), "Versión TLS: " + version);
        }
    }
}
