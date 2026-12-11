package mx.uv.fei.securevault.core;


import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.ConfigException;
import mx.uv.fei.securevault.core.data.DatabaseConnection;
import mx.uv.fei.securevault.core.network.CoreServer;
import mx.uv.fei.securevault.core.network.TlsSetupException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class Main {

    private static final Logger log = LoggerFactory.getLogger(Main.class);
    private static final String DEFAULT_CONFIG_FILE = "config.properties";
    private static final int CONFIG_PATH_INDEX = 0;
    private static final int EXIT_INVALID_CONFIG = 1;
    private static final int EXIT_DATABASE_UNAVAILABLE = 2;
    private static final int EXIT_TLS_UNAVAILABLE = 3;

    private Main() {
    }

    public static void main(String[] args) {
        String configPath = args.length > CONFIG_PATH_INDEX ? args[CONFIG_PATH_INDEX] : DEFAULT_CONFIG_FILE;
        try {
            AppConfig config = AppConfig.load(configPath);
            checkDatabase(config);
            startServer(config);
        } catch (ConfigException e) {
            log.error("Configuración inválida: {}", e.getMessage());
            System.exit(EXIT_INVALID_CONFIG);
        } catch (SQLException e) {
            log.error("No se pudo conectar a MySQL (SQLState {}): {}", e.getSQLState(), e.getMessage());
            System.exit(EXIT_DATABASE_UNAVAILABLE);
        } catch (TlsSetupException e) {
            log.error("No se pudo iniciar TLS: {}", e.getMessage());
            System.exit(EXIT_TLS_UNAVAILABLE);
        }
    }

    private static void checkDatabase(AppConfig config) throws SQLException {
        try (Connection connection = new DatabaseConnection(config.getDatabaseSettings()).open()) {
            log.info("Conexión a MySQL correcta");
        }
    }

    private static void startServer(AppConfig config) throws TlsSetupException {
        CoreServer server;
        try {
            server = CoreServer.open(config.getServerSettings());
        } finally {
            config.getServerSettings().getKeystore().clearPassword();
        }
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
        server.serve();
    }
}
