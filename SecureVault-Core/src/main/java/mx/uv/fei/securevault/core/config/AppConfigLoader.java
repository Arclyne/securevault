package mx.uv.fei.securevault.core.config;


import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.Secret;


public final class AppConfigLoader {

    public static final String DB_PASSWORD_VARIABLE = "SV_DB_PASSWORD";
    public static final String KEYSTORE_PASSWORD_VARIABLE = "SV_KEYSTORE_PASSWORD";
    public static final String PROXY_KEY_VARIABLE = "SV_PROXY_PSK";
    public static final String SECURITY_LOG_KEY_VARIABLE = "SV_LOG_KEY";
    public static final String DATA_KEY_VARIABLE = "SV_DATA_KEY";
    public static final String TOKEN_KEY_VARIABLE = "SV_TOKEN_KEY";
    public static final String SECURITY_LOG_ANCHOR_KEY = "security.log.anchor.file";
    public static final String DEFAULT_SECURITY_LOG_ANCHOR = "security-log.anchor";
    public static final String PROXY_ACCESS_KEY_ID_KEY = "proxy.access.key.id";
    public static final int MINIMUM_HMAC_KEY_BYTES = 32;
    public static final String PROXY_MAX_CLOCK_SKEW_KEY = "proxy.max.clock.skew.seconds";
    public static final int DEFAULT_PROXY_MAX_CLOCK_SKEW_SECONDS = 30;
    public static final int MAXIMUM_PROXY_MAX_CLOCK_SKEW_SECONDS = 300;
    public static final String SERVER_HOST_KEY = "server.host";
    public static final String SERVER_PORT_KEY = "server.port";
    public static final String SERVER_KEYSTORE_KEY = "server.keystore";
    public static final String SERVER_THREADS_KEY = "server.threads";
    public static final String SERVER_MAX_LINE_BYTES_KEY = "server.max.line.bytes";
    public static final String SERVER_LARGE_LINE_THRESHOLD_KEY = "server.large.line.threshold.bytes";
    public static final String SERVER_MAX_LARGE_REQUESTS_KEY = "server.max.large.requests";
    public static final String SERVER_REQUEST_TIMEOUT_KEY = "server.request.timeout.seconds";
    public static final String SERVER_CONNECTION_LIFETIME_KEY = "server.connection.lifetime.seconds";
    public static final String DB_URL_KEY = "db.url";
    public static final String DB_USER_KEY = "db.user";
    public static final String DEFAULT_HOST = "127.0.0.1";
    public static final int DEFAULT_THREAD_COUNT = 16;
    public static final int BYTES_PER_MEBIBYTE = 1024 * 1024;
    public static final int DEFAULT_MAX_LINE_BYTES = 3 * BYTES_PER_MEBIBYTE;
    public static final int MAXIMUM_MAX_LINE_BYTES = 8 * BYTES_PER_MEBIBYTE;
    public static final int DEFAULT_LARGE_LINE_THRESHOLD_BYTES = 65536;
    public static final int DEFAULT_MAX_LARGE_REQUESTS = 4;
    public static final int DEFAULT_REQUEST_TIMEOUT_SECONDS = 30;
    public static final int DEFAULT_CONNECTION_LIFETIME_SECONDS = 600;
    private static final String MYSQL_URL_PREFIX = "jdbc:mysql://";
    private static final int MINIMUM_PORT = 1;
    private static final int MAXIMUM_PORT = 65535;
    private static final String MISSING_FILE_MESSAGE = "Configuration file not found: ";
    private static final String UNREADABLE_FILE_MESSAGE = "Could not read configuration file: ";
    private static final String MISSING_PROPERTY_MESSAGE = "Missing property: ";
    private static final String NOT_A_NUMBER_MESSAGE = " is not a number";
    private static final String OUT_OF_RANGE_MESSAGE = " is out of range: ";
    private static final String NOT_POSITIVE_MESSAGE = " must be greater than zero";
    private static final String TOO_LARGE_MESSAGE = " must not exceed ";
    private static final String NOT_BELOW_MESSAGE = " must be less than ";
    private static final String WRONG_PREFIX_MESSAGE = " must start with ";
    private static final String INVALID_VALUE_MESSAGE = " is not valid";
    private static final String TOO_SHORT_MESSAGE = " must have at least ";
    private static final String WRONG_LENGTH_MESSAGE = " must have exactly ";
    private static final String SAME_KEY_MESSAGE = " must not hold the same key as ";
    private static final String WEAK_CRYPTO_POLICY_MESSAGE = "This JDK must allow AES keys of ";
    private static final String CRYPTO_POLICY_SUFFIX = " bits; use JDK 8u161 or later";
    private static final String AES_UNAVAILABLE_MESSAGE = "AES is not available in this JDK";
    private static final String BYTES_SUFFIX = " bytes";
    private static final String NOT_BASE64_MESSAGE = " is not valid Base64";
    private static final String MISSING_VARIABLE_MESSAGE = "Missing environment variable: ";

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
        LineLimits lineLimits = readLineLimits(properties);
        int maxLargeRequests = readMaxLargeRequests(properties, threadCount);
        int requestTimeoutMillis = readMillis(properties, SERVER_REQUEST_TIMEOUT_KEY, DEFAULT_REQUEST_TIMEOUT_SECONDS);
        int connectionLifetimeMillis = readMillis(properties, SERVER_CONNECTION_LIFETIME_KEY,
                DEFAULT_CONNECTION_LIFETIME_SECONDS);
        String databaseUrl = readDatabaseUrl(properties);
        String databaseUser = readRequired(properties, DB_USER_KEY);
        Secret keystorePassword = readSecret(environment, KEYSTORE_PASSWORD_VARIABLE);
        Secret databasePassword = readSecret(environment, DB_PASSWORD_VARIABLE);
        AccessKeyId proxyAccessKeyId = readAccessKeyId(properties);
        Map<String, SecretKey> keysByVariable = readKeys(environment);
        String securityLogAnchorPath = readOptional(properties, SECURITY_LOG_ANCHOR_KEY, DEFAULT_SECURITY_LOG_ANCHOR);
        int proxyMaxClockSkewSeconds = readClockSkew(properties);

        return new AppConfig(serverHost, serverPort, keystorePath, keystorePassword, threadCount, lineLimits,
                maxLargeRequests, requestTimeoutMillis, connectionLifetimeMillis, databaseUrl, databaseUser,
                databasePassword, proxyAccessKeyId, keysByVariable.get(PROXY_KEY_VARIABLE), proxyMaxClockSkewSeconds,
                keysByVariable.get(SECURITY_LOG_KEY_VARIABLE), securityLogAnchorPath,
                keysByVariable.get(DATA_KEY_VARIABLE), keysByVariable.get(TOKEN_KEY_VARIABLE));
    }

    public static SecretKey loadDataKey(Function<String, String> environment) throws ConfigException {
        return readAesKey(environment, DATA_KEY_VARIABLE);
    }

    static void requireAesKeySupport(int maxAllowedKeyBits) throws ConfigException {
        if (maxAllowedKeyBits < FieldCipher.KEY_BITS) {
            throw new ConfigException(WEAK_CRYPTO_POLICY_MESSAGE + FieldCipher.KEY_BITS + CRYPTO_POLICY_SUFFIX);
        }
    }

    private static Properties readProperties(Path path) throws ConfigException {
        if (!Files.isRegularFile(path)) {
            throw new ConfigException(MISSING_FILE_MESSAGE + path.toAbsolutePath());
        }
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(path)) {
            properties.load(input);
        } catch (IOException e) {
            throw new ConfigException(UNREADABLE_FILE_MESSAGE + path.toAbsolutePath(), e);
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
            throw new ConfigException(MISSING_PROPERTY_MESSAGE + key);
        }

        return value.trim();
    }

    private static int parseNumber(String key, String value) throws ConfigException {
        int number;
        try {
            number = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new ConfigException(key + NOT_A_NUMBER_MESSAGE, e);
        }

        return number;
    }

    private static int readPort(Properties properties) throws ConfigException {
        int port = parseNumber(SERVER_PORT_KEY, readRequired(properties, SERVER_PORT_KEY));
        if (port < MINIMUM_PORT || port > MAXIMUM_PORT) {
            throw new ConfigException(SERVER_PORT_KEY + OUT_OF_RANGE_MESSAGE + port);
        }

        return port;
    }

    private static int readPositive(Properties properties, String key, int defaultValue) throws ConfigException {
        String value = readOptional(properties, key, String.valueOf(defaultValue));
        int number = parseNumber(key, value);
        if (number < 1) {
            throw new ConfigException(key + NOT_POSITIVE_MESSAGE);
        }

        return number;
    }

    private static LineLimits readLineLimits(Properties properties) throws ConfigException {
        int maxLineBytes = readPositive(properties, SERVER_MAX_LINE_BYTES_KEY, DEFAULT_MAX_LINE_BYTES);
        requireAtMost(SERVER_MAX_LINE_BYTES_KEY, maxLineBytes, MAXIMUM_MAX_LINE_BYTES);
        int thresholdBytes = readPositive(properties, SERVER_LARGE_LINE_THRESHOLD_KEY,
                DEFAULT_LARGE_LINE_THRESHOLD_BYTES);
        requireBelow(SERVER_LARGE_LINE_THRESHOLD_KEY, thresholdBytes, maxLineBytes);

        return new LineLimits(maxLineBytes, thresholdBytes);
    }

    private static int readMaxLargeRequests(Properties properties, int threadCount) throws ConfigException {
        int maxLargeRequests = readPositive(properties, SERVER_MAX_LARGE_REQUESTS_KEY, DEFAULT_MAX_LARGE_REQUESTS);
        requireAtMost(SERVER_MAX_LARGE_REQUESTS_KEY, maxLargeRequests, threadCount);

        return maxLargeRequests;
    }

    private static void requireAtMost(String key, int value, int maximum) throws ConfigException {
        if (value > maximum) {
            throw new ConfigException(key + TOO_LARGE_MESSAGE + maximum);
        }
    }

    private static void requireBelow(String key, int value, int limit) throws ConfigException {
        if (value >= limit) {
            throw new ConfigException(key + NOT_BELOW_MESSAGE + limit);
        }
    }

    private static int readClockSkew(Properties properties) throws ConfigException {
        int seconds = readPositive(properties, PROXY_MAX_CLOCK_SKEW_KEY, DEFAULT_PROXY_MAX_CLOCK_SKEW_SECONDS);
        if (seconds > MAXIMUM_PROXY_MAX_CLOCK_SKEW_SECONDS) {
            throw new ConfigException(
                    PROXY_MAX_CLOCK_SKEW_KEY + TOO_LARGE_MESSAGE + MAXIMUM_PROXY_MAX_CLOCK_SKEW_SECONDS);
        }

        return seconds;
    }

    private static int readMillis(Properties properties, String key, int defaultSeconds) throws ConfigException {
        return (int) TimeUnit.SECONDS.toMillis(readPositive(properties, key, defaultSeconds));
    }

    private static String readDatabaseUrl(Properties properties) throws ConfigException {
        String url = readRequired(properties, DB_URL_KEY);
        if (!url.startsWith(MYSQL_URL_PREFIX)) {
            throw new ConfigException(DB_URL_KEY + WRONG_PREFIX_MESSAGE + MYSQL_URL_PREFIX);
        }

        return url;
    }

    private static AccessKeyId readAccessKeyId(Properties properties) throws ConfigException {
        AccessKeyId accessKeyId;
        try {
            accessKeyId = AccessKeyId.of(readRequired(properties, PROXY_ACCESS_KEY_ID_KEY));
        } catch (IllegalArgumentException e) {
            throw new ConfigException(PROXY_ACCESS_KEY_ID_KEY + INVALID_VALUE_MESSAGE, e);
        }

        return accessKeyId;
    }

    private static Map<String, SecretKey> readKeys(Function<String, String> environment) throws ConfigException {
        Map<String, SecretKey> keysByVariable = new LinkedHashMap<>();
        keysByVariable.put(PROXY_KEY_VARIABLE, readHmacKey(environment, PROXY_KEY_VARIABLE));
        keysByVariable.put(SECURITY_LOG_KEY_VARIABLE, readHmacKey(environment, SECURITY_LOG_KEY_VARIABLE));
        keysByVariable.put(TOKEN_KEY_VARIABLE, readHmacKey(environment, TOKEN_KEY_VARIABLE));
        keysByVariable.put(DATA_KEY_VARIABLE, readAesKey(environment, DATA_KEY_VARIABLE));
        requireDistinctKeys(keysByVariable);

        return keysByVariable;
    }

    private static SecretKey readHmacKey(Function<String, String> environment, String variable)
            throws ConfigException {
        byte[] keyBytes = decodeKey(readEnvironment(environment, variable), variable);
        requireKeyLength(keyBytes, keyBytes.length >= MINIMUM_HMAC_KEY_BYTES,
                variable + TOO_SHORT_MESSAGE + MINIMUM_HMAC_KEY_BYTES + BYTES_SUFFIX);

        return toSecretKey(keyBytes, MessageAuthenticator.ALGORITHM);
    }

    private static SecretKey readAesKey(Function<String, String> environment, String variable)
            throws ConfigException {
        requireAesKeySupport(readMaxAllowedAesKeyBits());
        byte[] keyBytes = decodeKey(readEnvironment(environment, variable), variable);
        requireKeyLength(keyBytes, keyBytes.length == FieldCipher.KEY_BYTES,
                variable + WRONG_LENGTH_MESSAGE + FieldCipher.KEY_BYTES + BYTES_SUFFIX);

        return toSecretKey(keyBytes, FieldCipher.ALGORITHM);
    }

    private static int readMaxAllowedAesKeyBits() throws ConfigException {
        int maxAllowedKeyBits;
        try {
            maxAllowedKeyBits = Cipher.getMaxAllowedKeyLength(FieldCipher.ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new ConfigException(AES_UNAVAILABLE_MESSAGE, e);
        }

        return maxAllowedKeyBits;
    }

    private static void requireKeyLength(byte[] keyBytes, boolean hasValidLength, String failureMessage)
            throws ConfigException {
        if (!hasValidLength) {
            Secret.wipe(keyBytes);
            throw new ConfigException(failureMessage);
        }
    }

    private static SecretKey toSecretKey(byte[] keyBytes, String algorithm) {
        SecretKey key = new SecretKeySpec(keyBytes, algorithm);
        Secret.wipe(keyBytes);

        return key;
    }

    private static void requireDistinctKeys(Map<String, SecretKey> keysByVariable) throws ConfigException {
        List<Map.Entry<String, SecretKey>> entries = new ArrayList<>(keysByVariable.entrySet());
        for (int first = 0; first < entries.size(); first++) {
            for (int second = first + 1; second < entries.size(); second++) {
                requireDifferentKeys(entries.get(first), entries.get(second));
            }
        }
    }

    private static void requireDifferentKeys(Map.Entry<String, SecretKey> first, Map.Entry<String, SecretKey> second)
            throws ConfigException {
        byte[] firstBytes = first.getValue().getEncoded();
        byte[] secondBytes = second.getValue().getEncoded();
        boolean isSameKey = MessageDigest.isEqual(firstBytes, secondBytes);
        Secret.wipe(firstBytes);
        Secret.wipe(secondBytes);
        if (isSameKey) {
            throw new ConfigException(first.getKey() + SAME_KEY_MESSAGE + second.getKey());
        }
    }

    private static byte[] decodeKey(String encodedKey, String variable) throws ConfigException {
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(encodedKey);
        } catch (IllegalArgumentException e) {
            throw new ConfigException(variable + NOT_BASE64_MESSAGE, e);
        }

        return keyBytes;
    }

    private static String readEnvironment(Function<String, String> environment, String variable) throws ConfigException {
        String value = environment.apply(variable);
        if (value == null || value.isEmpty()) {
            throw new ConfigException(MISSING_VARIABLE_MESSAGE + variable);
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
