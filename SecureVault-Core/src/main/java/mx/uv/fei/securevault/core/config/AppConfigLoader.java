package mx.uv.fei.securevault.core.config;


import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.domain.InvalidDomainValueException;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.Secret;


public final class AppConfigLoader {

    public static final String DB_PASSWORD_VARIABLE = "SV_DB_PASSWORD";
    public static final String KEYSTORE_PASSWORD_VARIABLE = "SV_KEYSTORE_PASSWORD";
    public static final String PROXY_KEY_VARIABLE = "SV_PROXY_PSK";
    public static final String PROXY_ACCESS_KEY_ID_KEY = "proxy.access.key.id";
    public static final int MINIMUM_PROXY_KEY_BYTES = 32;
    public static final String PROXY_MAX_CLOCK_SKEW_KEY = "proxy.max.clock.skew.seconds";
    public static final int DEFAULT_PROXY_MAX_CLOCK_SKEW_SECONDS = 30;
    public static final String SERVER_HOST_KEY = "server.host";
    public static final String SERVER_PORT_KEY = "server.port";
    public static final String SERVER_KEYSTORE_KEY = "server.keystore";
    public static final String SERVER_THREADS_KEY = "server.threads";
    public static final String SERVER_MAX_LINE_BYTES_KEY = "server.max.line.bytes";
    public static final String SERVER_REQUEST_TIMEOUT_KEY = "server.request.timeout.seconds";
    public static final String SERVER_CONNECTION_LIFETIME_KEY = "server.connection.lifetime.seconds";
    public static final String DB_URL_KEY = "db.url";
    public static final String DB_USER_KEY = "db.user";
    public static final String DEFAULT_HOST = "127.0.0.1";
    public static final int DEFAULT_THREAD_COUNT = 16;
    public static final int DEFAULT_MAX_LINE_BYTES = 65536;
    public static final int DEFAULT_REQUEST_TIMEOUT_SECONDS = 30;
    public static final int DEFAULT_CONNECTION_LIFETIME_SECONDS = 600;
    private static final String MYSQL_URL_PREFIX = "jdbc:mysql://";
    private static final int MINIMUM_PORT = 1;
    private static final int MAXIMUM_PORT = 65535;

    private AppConfigLoader() {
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
        int requestTimeoutMillis = readMillis(properties, SERVER_REQUEST_TIMEOUT_KEY, DEFAULT_REQUEST_TIMEOUT_SECONDS);
        int connectionLifetimeMillis = readMillis(properties, SERVER_CONNECTION_LIFETIME_KEY,
                DEFAULT_CONNECTION_LIFETIME_SECONDS);
        String databaseUrl = readDatabaseUrl(properties);
        String databaseUser = readRequired(properties, DB_USER_KEY);
        Secret keystorePassword = readSecret(environment, KEYSTORE_PASSWORD_VARIABLE);
        Secret databasePassword = readSecret(environment, DB_PASSWORD_VARIABLE);
        AccessKeyId proxyAccessKeyId = readAccessKeyId(properties);
        SecretKey proxyKey = readProxyKey(environment);
        int proxyMaxClockSkewSeconds = readPositive(properties, PROXY_MAX_CLOCK_SKEW_KEY,
                DEFAULT_PROXY_MAX_CLOCK_SKEW_SECONDS);

        return new AppConfig(serverHost, serverPort, keystorePath, keystorePassword, threadCount, maxLineBytes,
                requestTimeoutMillis, connectionLifetimeMillis, databaseUrl, databaseUser, databasePassword,
                proxyAccessKeyId, proxyKey, proxyMaxClockSkewSeconds);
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
        if (number < 1) {
            throw new ConfigException(key + " debe ser mayor que cero");
        }

        return number;
    }

    private static int readMillis(Properties properties, String key, int defaultSeconds) throws ConfigException {
        return (int) TimeUnit.SECONDS.toMillis(readPositive(properties, key, defaultSeconds));
    }

    private static String readDatabaseUrl(Properties properties) throws ConfigException {
        String url = readRequired(properties, DB_URL_KEY);
        if (!url.startsWith(MYSQL_URL_PREFIX)) {
            throw new ConfigException(DB_URL_KEY + " debe empezar con " + MYSQL_URL_PREFIX);
        }

        return url;
    }

    private static AccessKeyId readAccessKeyId(Properties properties) throws ConfigException {
        AccessKeyId accessKeyId;
        try {
            accessKeyId = AccessKeyId.of(readRequired(properties, PROXY_ACCESS_KEY_ID_KEY));
        } catch (InvalidDomainValueException e) {
            throw new ConfigException(PROXY_ACCESS_KEY_ID_KEY + " no es válido", e);
        }

        return accessKeyId;
    }

    private static SecretKey readProxyKey(Function<String, String> environment) throws ConfigException {
        byte[] keyBytes = decodeProxyKey(readEnvironment(environment, PROXY_KEY_VARIABLE));
        SecretKey proxyKey;
        try {
            requireMinimumKeyLength(keyBytes);
            proxyKey = new SecretKeySpec(keyBytes, MessageAuthenticator.ALGORITHM);
        } finally {
            Secret.wipe(keyBytes);
        }

        return proxyKey;
    }

    private static void requireMinimumKeyLength(byte[] keyBytes) throws ConfigException {
        if (keyBytes.length < MINIMUM_PROXY_KEY_BYTES) {
            throw new ConfigException(PROXY_KEY_VARIABLE + " debe tener al menos " + MINIMUM_PROXY_KEY_BYTES + " bytes");
        }
    }

    private static byte[] decodeProxyKey(String encodedKey) throws ConfigException {
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(encodedKey);
        } catch (IllegalArgumentException e) {
            throw new ConfigException(PROXY_KEY_VARIABLE + " no es Base64 válido", e);
        }

        return keyBytes;
    }

    private static String readEnvironment(Function<String, String> environment, String variable) throws ConfigException {
        String value = environment.apply(variable);
        if (value == null || value.isEmpty()) {
            throw new ConfigException("Falta la variable de entorno " + variable);
        }

        return value;
    }

    private static Secret readSecret(Function<String, String> environment, String variable) throws ConfigException {
        char[] characters = readEnvironment(environment, variable).toCharArray();
        Secret secret = new Secret(characters);
        Secret.wipe(characters);

        return secret;
    }
}
