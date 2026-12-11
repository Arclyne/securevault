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
    public static final String SERVER_PORT_KEY = "server.port";
    public static final String DB_URL_KEY = "db.url";
    public static final String DB_USER_KEY = "db.user";
    private static final String MYSQL_URL_PREFIX = "jdbc:mysql://";
    private static final int MINIMUM_PORT = 1;
    private static final int MAXIMUM_PORT = 65535;
    private static final char CLEARED_CHARACTER = '\0';

    private final int serverPort;
    private final DatabaseSettings databaseSettings;

    private AppConfig(int serverPort, DatabaseSettings databaseSettings) {
        this.serverPort = serverPort;
        this.databaseSettings = databaseSettings;
    }

    public static AppConfig load(String filePath) throws ConfigException {
        return load(filePath, System::getenv);
    }

    public static AppConfig load(String filePath, Function<String, String> environment) throws ConfigException {
        Properties properties = readProperties(Paths.get(filePath));
        int serverPort = readPort(properties);
        String databaseUrl = readDatabaseUrl(properties);
        String databaseUser = readRequired(properties, DB_USER_KEY);
        char[] databasePassword = readSecret(environment, DB_PASSWORD_VARIABLE);
        DatabaseSettings databaseSettings = new DatabaseSettings(databaseUrl, databaseUser, databasePassword);
        Arrays.fill(databasePassword, CLEARED_CHARACTER);

        return new AppConfig(serverPort, databaseSettings);
    }

    private static Properties readProperties(Path path) throws ConfigException {
        if (!Files.isRegularFile(path)) {
            throw new ConfigException("No existe el archivo de configuración: " + path.toAbsolutePath());
        }
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(path)) {
            properties.load(input);
        } catch (IOException e) {
            throw new ConfigException("No se pudo leer el archivo de configuración: " + path.toAbsolutePath(), e);
        }

        return properties;
    }

    private static String readRequired(Properties properties, String key) throws ConfigException {
        String value = properties.getProperty(key);
        if (value == null || value.trim().isEmpty()) {
            throw new ConfigException("Falta la propiedad " + key);
        }

        return value.trim();
    }

    private static int readPort(Properties properties) throws ConfigException {
        String value = readRequired(properties, SERVER_PORT_KEY);
        int port;
        try {
            port = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new ConfigException(SERVER_PORT_KEY + " no es un número", e);
        }
        if (port < MINIMUM_PORT || port > MAXIMUM_PORT) {
            throw new ConfigException(SERVER_PORT_KEY + " fuera de rango: " + port);
        }

        return port;
    }

    private static String readDatabaseUrl(Properties properties) throws ConfigException {
        String url = readRequired(properties, DB_URL_KEY);
        if (!url.startsWith(MYSQL_URL_PREFIX)) {
            throw new ConfigException(DB_URL_KEY + " debe empezar con " + MYSQL_URL_PREFIX);
        }

        return url;
    }

    private static char[] readSecret(Function<String, String> environment, String variable) throws ConfigException {
        String value = environment.apply(variable);
        if (value == null || value.isEmpty()) {
            throw new ConfigException("Falta la variable de entorno " + variable);
        }

        return value.toCharArray();
    }

    public int getServerPort() {
        return serverPort;
    }

    public DatabaseSettings getDatabaseSettings() {
        return databaseSettings;
    }

    public void clearSecrets() {
        databaseSettings.clearPassword();
    }
}
