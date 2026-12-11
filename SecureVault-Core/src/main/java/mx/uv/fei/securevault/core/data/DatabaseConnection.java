package mx.uv.fei.securevault.core.data;


import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Properties;

import mx.uv.fei.securevault.core.config.AppConfig;


public final class DatabaseConnection {

    private static final String USER_PROPERTY = "user";
    private static final String PASSWORD_PROPERTY = "password";
    private static final char CLEARED_CHARACTER = '\0';

    private final AppConfig config;

    public DatabaseConnection(AppConfig config) {
        this.config = config;
    }

    public Connection open() throws SQLException {
        Properties credentials = new Properties();
        char[] password = config.copyDatabasePassword();
        Connection connection;
        try {
            credentials.setProperty(USER_PROPERTY, config.getDatabaseUser());
            credentials.setProperty(PASSWORD_PROPERTY, new String(password));
            connection = DriverManager.getConnection(config.getDatabaseUrl(), credentials);
        } finally {
            Arrays.fill(password, CLEARED_CHARACTER);
            credentials.clear();
        }

        return connection;
    }
}
