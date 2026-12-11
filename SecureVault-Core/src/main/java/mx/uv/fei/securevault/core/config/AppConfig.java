package mx.uv.fei.securevault.core.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Properties;
import java.util.function.Function;

public final class AppConfig {

    public static final String DB_PASSWORD_VARIABLE = "SV_DB_PASSWORD";

    private final int serverPort;
    private final String databaseUrl;
    private final String databaseUser;
    private final char[] databasePassword;

    private AppConfig(int serverPort, String databaseUrl, String databaseUser, char[] databasePassword) {
        this.serverPort = serverPort;
        this.databaseUrl = databaseUrl;
        this.databaseUser = databaseUser;
        this.databasePassword = databasePassword;
    }

    public static AppConfig load(String filePath) throws IOException {
        return load(filePath, System::getenv);
    }

    public static AppConfig load(String filePath, Function<String, String> environment) throws IOException {
        Path path = Paths.get(filePath);
        if (!Files.isRegularFile(path)) {
            throw new IOException("No existe el archivo de configuración: " + path.toAbsolutePath());
        }
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(path)) {
            properties.load(input);
        }
        int port = readPort(properties, "server.port");
        String url = readRequired(properties, "db.url");
        if (!url.startsWith("jdbc:mysql://")) {
            throw new IOException("db.url debe ser una URL jdbc:mysql://");
        }
        String user = readRequired(properties, "db.user");
        char[] password = readSecret(environment, DB_PASSWORD_VARIABLE);
        return new AppConfig(port, url, user, password);
    }

    private static String readRequired(Properties properties, String key) throws IOException {
        String value = properties.getProperty(key);
        if (value == null || value.trim().isEmpty()) {
            throw new IOException("Falta la propiedad " + key);
        }
        return value.trim();
    }

    private static int readPort(Properties properties, String key) throws IOException {
        String value = readRequired(properties, key);
        int port;
        try {
            port = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IOException(key + " no es un número");
        }
        if (port < 1 || port > 65535) {
            throw new IOException(key + " fuera de rango: " + port);
        }
        return port;
    }

    private static char[] readSecret(Function<String, String> environment, String variable) throws IOException {
        String value = environment.apply(variable);
        if (value == null || value.isEmpty()) {
            throw new IOException("Falta la variable de entorno " + variable);
        }
        return value.toCharArray();
    }

    public int getServerPort() {
        return serverPort;
    }

    public String getDatabaseUrl() {
        return databaseUrl;
    }

    public String getDatabaseUser() {
        return databaseUser;
    }

    public char[] copyDatabasePassword() {
        return Arrays.copyOf(databasePassword, databasePassword.length);
    }

    public void clearSecrets() {
        Arrays.fill(databasePassword, '\0');
    }
}
