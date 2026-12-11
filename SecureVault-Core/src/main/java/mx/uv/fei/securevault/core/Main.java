package mx.uv.fei.securevault.core;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.ConfigException;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.network.CoreServer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class Main {

    private static final Logger log = LoggerFactory.getLogger(Main.class);
    private static final String DEFAULT_CONFIG_FILE = "config.properties";
    private static final int EXIT_INVALID_CONFIG = 1;
    private static final int EXIT_DATABASE_UNAVAILABLE = 2;
    private static final int EXIT_TLS_UNAVAILABLE = 3;
    private static final String INVALID_CONFIG_LOG = "Invalid configuration: {}";
    private static final String DATABASE_UNAVAILABLE_LOG = "Could not connect to MySQL (SQLState {}): {}";
    private static final String TLS_UNAVAILABLE_LOG = "Could not start TLS: {}";
    private static final String DATABASE_READY_LOG = "MySQL connection OK";

    private Main() {
    }

    public static void main(String[] args) {
        String configPath = args.length > 0 ? args[0] : DEFAULT_CONFIG_FILE;
        try {
            AppConfig config = AppConfigLoader.load(configPath);
            checkDatabase(config);
            startServer(config);
        } catch (ConfigException e) {
            log.error(INVALID_CONFIG_LOG, e.getMessage());
            System.exit(EXIT_INVALID_CONFIG);
        } catch (SQLException e) {
            log.error(DATABASE_UNAVAILABLE_LOG, e.getSQLState(), e.getMessage());
            System.exit(EXIT_DATABASE_UNAVAILABLE);
        } catch (IOException | GeneralSecurityException e) {
            log.error(TLS_UNAVAILABLE_LOG, e.getMessage());
            System.exit(EXIT_TLS_UNAVAILABLE);
        }
    }

    private static void checkDatabase(AppConfig config) throws SQLException {
        try (Connection connection = new DatabaseConnectionFactory(config).open()) {
            log.info(DATABASE_READY_LOG);
        }
    }

    private static void startServer(AppConfig config) throws IOException, GeneralSecurityException {
        CoreServer server;
        try {
            server = CoreServer.open(config);
        } finally {
            config.getKeystorePassword().wipe();
        }
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
        server.serve();
    }
}
