package mx.uv.fei.securevault.core.data;


import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.security.Secret;


public final class DatabaseConnectionFactory {

    private static final String USER_PROPERTY = "user";
    private static final String PASSWORD_PROPERTY = "password";

    private final AppConfig config;

    public DatabaseConnectionFactory(AppConfig config) {
        this.config = config;
    }

    public Connection open() throws SQLException {
        Properties credentials = new Properties();
        char[] password = config.getDatabasePassword().copyValue();
        Connection connection;
        try {
            credentials.setProperty(USER_PROPERTY, config.getDatabaseUser());
            credentials.setProperty(PASSWORD_PROPERTY, new String(password));
            connection = DriverManager.getConnection(config.getDatabaseUrl(), credentials);
        } finally {
            Secret.wipe(password);
            credentials.clear();
        }

        return connection;
    }
}
