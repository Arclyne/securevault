package mx.uv.fei.securevault.core;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.data.DatabaseConnection;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;

public final class Main {

    private static final String CONFIG_FILE = "config.properties";

    private Main() {
    }

    public static void main(String[] args) {
        String path = args.length > 0 ? args[0] : CONFIG_FILE;
        AppConfig config;
        try {
            config = AppConfig.load(path);
        } catch (IOException e) {
            System.err.println("Configuración inválida: " + e.getMessage());
            System.exit(1);
            return;
        }
        try (Connection connection = new DatabaseConnection(config).open()) {
            System.out.println("Conexión a MySQL correcta. Puerto del servidor: " + config.getServerPort());
        } catch (SQLException e) {
            System.err.println("No se pudo conectar a MySQL (SQLState " + e.getSQLState() + "): " + e.getMessage());
            System.exit(2);
        } finally {
            config.clearSecrets();
        }
    }
}
