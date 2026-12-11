package mx.uv.fei.securevault.core.config;


import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;


public final class AppConfig {

    public static final String DB_PASSWORD_VARIABLE = "SV_DB_PASSWORD";
    public static final String KEYSTORE_PASSWORD_VARIABLE = "SV_KEYSTORE_PASSWORD";
    public static final String SERVER_HOST_KEY = "server.host";
    public static final String SERVER_PORT_KEY = "server.port";
    public static final String SERVER_KEYSTORE_KEY = "server.keystore";
    public static final String SERVER_THREADS_KEY = "server.threads";
    public static final String SERVER_MAX_LINE_BYTES_KEY = "server.max.line.bytes";
    public static final String SERVER_READ_TIMEOUT_KEY = "server.read.timeout.seconds";
    public static final String DB_URL_KEY = "db.url";
    public static final String DB_USER_KEY = "db.user";
    public static final String DEFAULT_HOST = "127.0.0.1";
    public static final int DEFAULT_THREAD_COUNT = 16;
    public static final int DEFAULT_MAX_LINE_BYTES = 65536;
    public static final int DEFAULT_READ_TIMEOUT_SECONDS = 30;
    private static final String MYSQL_URL_PREFIX = "jdbc:mysql://";
    private static final int MINIMUM_PORT = 1;
    private static final int MAXIMUM_PORT = 65535;
    private static final int MINIMUM_POSITIVE = 1;
    private static final char CLEARED_CHARACTER = '\0';

    private final String serverHost;
    private final int serverPort;
    private final String keystorePath;
    private final char[] keystorePassword;
    private final int threadCount;
    private final int maxLineBytes;
    private final int readTimeoutMillis;
    private final String databaseUrl;
    private final String databaseUser;
    private final char[] databasePassword;

    public AppConfig(String serverHost, int serverPort, String keystorePath, char[] keystorePassword,
                     int threadCount, int maxLineBytes, int readTimeoutMillis,
                     String databaseUrl, String databaseUser, char[] databasePassword) {
        this.serverHost = serverHost;
        this.serverPort = serverPort;
        this.keystorePath = keystorePath;
        this.keystorePassword = Arrays.copyOf(keystorePassword, keystorePassword.length);
        this.threadCount = threadCount;
        this.maxLineBytes = maxLineBytes;
        this.readTimeoutMillis = readTimeoutMillis;
        this.databaseUrl = databaseUrl;
        this.databaseUser = databaseUser;
        this.databasePassword = Arrays.copyOf(databasePassword, databasePassword.length);
    }

    public static AppConfig load(String filePath) throws ConfigException {
        return load(filePath, System::getenv);
    }

    public static AppConfig load(String filePath, Function<String, String> environment) throws ConfigException {
        Properties properties = readProperties(Paths.get(filePath));
        String serverHost = readOptional(properties, SERVER_HOST_KEY, DEFAULT_HOST);
        int serverPort = readPort(properties);
        String keystorePath = readRequired(properties, SERVER_KEYSTORE_KEY);
        int threadCount = readPositive(properties, SERVER_THREADS_KEY, DEFAULT_THREAD_COUNT);
        int maxLineBytes = readPositive(properties, SERVER_MAX_LINE_BYTES_KEY, DEFAULT_MAX_LINE_BYTES);
        int readTimeoutSeconds = readPositive(properties, SERVER_READ_TIMEOUT_KEY, DEFAULT_READ_TIMEOUT_SECONDS);
        String databaseUrl = readDatabaseUrl(properties);
        String databaseUser = readRequired(properties, DB_USER_KEY);
        char[] keystorePassword = readSecret(environment, KEYSTORE_PASSWORD_VARIABLE);
        char[] databasePassword = readSecret(environment, DB_PASSWORD_VARIABLE);
        AppConfig config = new AppConfig(serverHost, serverPort, keystorePath, keystorePassword,
                threadCount, maxLineBytes, (int) TimeUnit.SECONDS.toMillis(readTimeoutSeconds),
                databaseUrl, databaseUser, databasePassword);
        Arrays.fill(keystorePassword, CLEARED_CHARACTER);
        Arrays.fill(databasePassword, CLEARED_CHARACTER);

        return config;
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

    private static String readOptional(Properties properties, String key, String defaultValue) {
        String value = properties.getProperty(key);
        String result = defaultValue;
        if (value != null && !value.trim().isEmpty()) {
            result = value.trim();
        }

        return result;
    }

    private static String readRequired(Properties properties, String key) throws ConfigException {
        String value = properties.getProperty(key);
        if (value == null || value.trim().isEmpty()) {
            throw new ConfigException("Falta la propiedad " + key);
        }

        return value.trim();
    }

    private static int parseNumber(String key, String value) throws ConfigException {
        int number;
        try {
            number = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new ConfigException(key + " no es un número", e);
        }

        return number;
    }

    private static int readPort(Properties properties) throws ConfigException {
        int port = parseNumber(SERVER_PORT_KEY, readRequired(properties, SERVER_PORT_KEY));
        if (port < MINIMUM_PORT || port > MAXIMUM_PORT) {
            throw new ConfigException(SERVER_PORT_KEY + " fuera de rango: " + port);
        }

        return port;
    }

    private static int readPositive(Properties properties, String key, int defaultValue) throws ConfigException {
        String value = readOptional(properties, key, String.valueOf(defaultValue));
        int number = parseNumber(key, value);
        if (number < MINIMUM_POSITIVE) {
            throw new ConfigException(key + " debe ser mayor que cero");
        }

        return number;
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

    public String getServerHost() {
        return serverHost;
    }

    public int getServerPort() {
        return serverPort;
    }

    public String getKeystorePath() {
        return keystorePath;
    }

    public char[] copyKeystorePassword() {
        return Arrays.copyOf(keystorePassword, keystorePassword.length);
    }

    public int getThreadCount() {
        return threadCount;
    }

    public int getMaxLineBytes() {
        return maxLineBytes;
    }

    public int getReadTimeoutMillis() {
        return readTimeoutMillis;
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

    public void clearKeystorePassword() {
        Arrays.fill(keystorePassword, CLEARED_CHARACTER);
    }

    public void clearSecrets() {
        clearKeystorePassword();
        Arrays.fill(databasePassword, CLEARED_CHARACTER);
    }
}
