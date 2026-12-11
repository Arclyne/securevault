package mx.uv.fei.securevault.core.data;

import mx.uv.fei.securevault.core.config.AppConfig;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Properties;

public final class DatabaseConnection {

    private final AppConfig config;

    public DatabaseConnection(AppConfig config) {
        this.config = config;
    }

    public Connection open() throws SQLException {
        Properties properties = new Properties();
        properties.setProperty("user", config.getDatabaseUser());
        char[] password = config.copyDatabasePassword();
        try {
            properties.setProperty("password", new String(password));
            return DriverManager.getConnection(config.getDatabaseUrl(), properties);
        } finally {
            Arrays.fill(password, '\0');
            properties.clear();
        }
    }
}
