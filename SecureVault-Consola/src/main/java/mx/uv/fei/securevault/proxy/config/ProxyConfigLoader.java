package mx.uv.fei.securevault.proxy.config;


import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.regex.Pattern;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.proxy.listener.ListenerConfig;
import mx.uv.fei.securevault.proxy.security.MessageSigner;
import mx.uv.fei.securevault.proxy.security.Secret;


public final class ProxyConfigLoader {

    public static final String PROXY_KEY_VARIABLE = "SV_PROXY_PSK";
    public static final String TRUST_STORE_PASSWORD_VARIABLE = "SV_PROXY_TRUSTSTORE_PASSWORD";
    public static final String KEYSTORE_PASSWORD_VARIABLE = "SV_PROXY_KEYSTORE_PASSWORD";
    public static final String CORE_HOST_KEY = "core.host";
    public static final String CORE_PORT_KEY = "core.port";
    public static final String CORE_TRUST_STORE_KEY = "core.truststore";
    public static final String CORE_CONNECT_TIMEOUT_KEY = "core.connect.timeout.seconds";
    public static final String CORE_RESPONSE_TIMEOUT_KEY = "core.response.timeout.seconds";
    public static final String CORE_MAX_ENVELOPE_BYTES_KEY = "core.max.envelope.bytes";
    public static final String CORE_MAX_RESPONSE_BYTES_KEY = "core.max.response.bytes";
    public static final String ACCESS_KEY_ID_KEY = "proxy.access.key.id";
    public static final String PROXY_KEYSTORE_KEY = "proxy.keystore";
    public static final String PROXY_KEY_ALIAS_KEY = "proxy.key.alias";
    public static final String CLIENT_MAX_CLOCK_SKEW_KEY = "client.max.clock.skew.seconds";
    public static final String CLIENT_NONCE_CAPACITY_KEY = "client.nonce.capacity";
    public static final String LISTEN_HOST_KEY = "listen.host";
    public static final String LISTEN_PORT_KEY = "listen.port";
    public static final String LISTEN_THREADS_KEY = "listen.threads";
    public static final String CLIENT_MAX_CONNECTIONS_PER_IP_KEY = "client.max.connections.per.ip";
    public static final String CLIENT_REQUESTS_PER_SECOND_KEY = "client.requests.per.second";
    public static final String CLIENT_REQUEST_BURST_KEY = "client.request.burst";
    public static final String CLIENT_MAX_LINE_BYTES_KEY = "client.max.line.bytes";
    public static final String CLIENT_MAX_LARGE_REQUESTS_KEY = "client.max.large.requests";
    public static final String CLIENT_REQUEST_TIMEOUT_KEY = "client.request.timeout.seconds";
    public static final int DEFAULT_LISTEN_THREADS = 16;
    public static final int MAXIMUM_LISTEN_THREADS = 256;
    public static final int DEFAULT_MAX_CONNECTIONS_PER_IP = 4;
    public static final int MAXIMUM_MAX_CONNECTIONS_PER_IP = 64;
    public static final int DEFAULT_REQUESTS_PER_SECOND = 5;
    public static final int DEFAULT_REQUEST_BURST = 5;
    public static final int MAXIMUM_REQUEST_RATE = 1000;
    public static final int MINIMUM_MAX_LINE_BYTES = 64 * 1024;
    public static final int DEFAULT_MAX_LARGE_REQUESTS = 2;
    public static final int MAXIMUM_MAX_LARGE_REQUESTS = 64;
    public static final int DEFAULT_CLIENT_REQUEST_TIMEOUT_SECONDS = 30;
    public static final int DEFAULT_MAX_CLOCK_SKEW_SECONDS = 120;
    public static final int MAXIMUM_MAX_CLOCK_SKEW_SECONDS = 300;
    public static final int DEFAULT_NONCE_CAPACITY = 10000;
    public static final int MAXIMUM_NONCE_CAPACITY = 1000000;
    public static final int MINIMUM_HMAC_KEY_BYTES = 32;
    public static final int BYTES_PER_MEBIBYTE = 1024 * 1024;
    public static final int DEFAULT_MAX_FRAME_BYTES = 3 * BYTES_PER_MEBIBYTE;
    public static final int MAXIMUM_MAX_FRAME_BYTES = 8 * BYTES_PER_MEBIBYTE;
    public static final int DEFAULT_MAX_LINE_BYTES = 4 * BYTES_PER_MEBIBYTE;
    public static final int DEFAULT_CONNECT_TIMEOUT_SECONDS = 5;
    public static final int DEFAULT_RESPONSE_TIMEOUT_SECONDS = 30;
    public static final int MAXIMUM_TIMEOUT_SECONDS = 300;
    private static final Pattern ACCESS_KEY_ID_FORMAT = Pattern.compile("^[A-Za-z0-9-]{3,40}$");
    private static final int MINIMUM_PORT = 1;
    private static final int MAXIMUM_PORT = 65535;
    private static final String MISSING_FILE_MESSAGE = "Configuration file not found: ";
    private static final String UNREADABLE_FILE_MESSAGE = "Could not read configuration file: ";
    private static final String MISSING_PROPERTY_MESSAGE = "Missing property: ";
    private static final String NOT_A_NUMBER_MESSAGE = " is not a number";
    private static final String OUT_OF_RANGE_MESSAGE = " is out of range: ";
    private static final String INVALID_VALUE_MESSAGE = " is not valid";
    private static final String TOO_SHORT_MESSAGE = " must have at least ";
    private static final String BYTES_SUFFIX = " bytes";
    private static final String NOT_BASE64_MESSAGE = " is not valid Base64";
    private static final String MISSING_VARIABLE_MESSAGE = "Missing environment variable: ";

    private ProxyConfigLoader() {
    }

    public static ProxyConfig load(String filePath) throws ConfigException {
        return load(filePath, System::getenv);
    }

    public static ProxyConfig load(String filePath, Function<String, String> environment) throws ConfigException {
        Properties properties = readProperties(Paths.get(filePath));
        String coreHost = readRequired(properties, CORE_HOST_KEY);
        int corePort = readInRange(properties, CORE_PORT_KEY, new IntRange(MINIMUM_PORT, MAXIMUM_PORT));
        String trustStorePath = readRequired(properties, CORE_TRUST_STORE_KEY);
        int connectTimeoutMillis = readMillis(properties, CORE_CONNECT_TIMEOUT_KEY, DEFAULT_CONNECT_TIMEOUT_SECONDS);
        int responseTimeoutMillis = readMillis(properties, CORE_RESPONSE_TIMEOUT_KEY,
                DEFAULT_RESPONSE_TIMEOUT_SECONDS);
        int maxEnvelopeBytes = readFrameBytes(properties, CORE_MAX_ENVELOPE_BYTES_KEY);
        int maxResponseBytes = readFrameBytes(properties, CORE_MAX_RESPONSE_BYTES_KEY);
        String accessKeyId = readAccessKeyId(properties);
        Secret trustStorePassword = readSecret(environment, TRUST_STORE_PASSWORD_VARIABLE);
        SecretKey proxyKey = readHmacKey(environment, PROXY_KEY_VARIABLE);
        ClientChannelConfig clientChannel = readClientChannel(properties, environment);
        ListenerConfig listener = readListener(properties);

        return new ProxyConfig(coreHost, corePort, trustStorePath, trustStorePassword, connectTimeoutMillis,
                responseTimeoutMillis, maxEnvelopeBytes, maxResponseBytes, accessKeyId, proxyKey, clientChannel,
                listener);
    }

    private static ListenerConfig readListener(Properties properties) throws ConfigException {
        String listenHost = readRequired(properties, LISTEN_HOST_KEY);
        int listenPort = readInRange(properties, LISTEN_PORT_KEY, new IntRange(MINIMUM_PORT, MAXIMUM_PORT));
        int threadCount = readOptionalInRange(properties, LISTEN_THREADS_KEY,
                new IntRange(1, MAXIMUM_LISTEN_THREADS, DEFAULT_LISTEN_THREADS));
        int maxConnectionsPerIp = readOptionalInRange(properties, CLIENT_MAX_CONNECTIONS_PER_IP_KEY,
                new IntRange(1, MAXIMUM_MAX_CONNECTIONS_PER_IP, DEFAULT_MAX_CONNECTIONS_PER_IP));
        int requestsPerSecond = readOptionalInRange(properties, CLIENT_REQUESTS_PER_SECOND_KEY,
                new IntRange(1, MAXIMUM_REQUEST_RATE, DEFAULT_REQUESTS_PER_SECOND));
        int requestBurst = readOptionalInRange(properties, CLIENT_REQUEST_BURST_KEY,
                new IntRange(1, MAXIMUM_REQUEST_RATE, DEFAULT_REQUEST_BURST));
        int maxLineBytes = readOptionalInRange(properties, CLIENT_MAX_LINE_BYTES_KEY,
                new IntRange(MINIMUM_MAX_LINE_BYTES, MAXIMUM_MAX_FRAME_BYTES, DEFAULT_MAX_LINE_BYTES));
        int maxLargeRequests = readOptionalInRange(properties, CLIENT_MAX_LARGE_REQUESTS_KEY,
                new IntRange(1, MAXIMUM_MAX_LARGE_REQUESTS, DEFAULT_MAX_LARGE_REQUESTS));
        int requestTimeoutMillis = readMillis(properties, CLIENT_REQUEST_TIMEOUT_KEY,
                DEFAULT_CLIENT_REQUEST_TIMEOUT_SECONDS);

        return new ListenerConfig(listenHost, listenPort, threadCount, maxConnectionsPerIp, requestsPerSecond,
                requestBurst, maxLineBytes, maxLargeRequests, requestTimeoutMillis);
    }

    private static ClientChannelConfig readClientChannel(Properties properties, Function<String, String> environment)
            throws ConfigException {
        String keystorePath = readRequired(properties, PROXY_KEYSTORE_KEY);
        String keyAlias = readRequired(properties, PROXY_KEY_ALIAS_KEY);
        int maxClockSkewSeconds = readOptionalInRange(properties, CLIENT_MAX_CLOCK_SKEW_KEY,
                new IntRange(1, MAXIMUM_MAX_CLOCK_SKEW_SECONDS, DEFAULT_MAX_CLOCK_SKEW_SECONDS));
        int nonceCapacity = readOptionalInRange(properties, CLIENT_NONCE_CAPACITY_KEY,
                new IntRange(1, MAXIMUM_NONCE_CAPACITY, DEFAULT_NONCE_CAPACITY));
        Secret keystorePassword = readSecret(environment, KEYSTORE_PASSWORD_VARIABLE);

        return new ClientChannelConfig(keystorePath, keyAlias, keystorePassword, maxClockSkewSeconds, nonceCapacity);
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

    private static int readInRange(Properties properties, String key, IntRange range) throws ConfigException {
        int number = parseNumber(key, readRequired(properties, key));
        requireInRange(key, number, range);

        return number;
    }

    private static int readOptionalInRange(Properties properties, String key, IntRange range)
            throws ConfigException {
        int number = parseNumber(key, readOptional(properties, key, String.valueOf(range.getDefaultValue())));
        requireInRange(key, number, range);

        return number;
    }

    private static void requireInRange(String key, int number, IntRange range) throws ConfigException {
        if (!range.contains(number)) {
            throw new ConfigException(key + OUT_OF_RANGE_MESSAGE + number);
        }
    }

    private static int readMillis(Properties properties, String key, int defaultSeconds) throws ConfigException {
        IntRange range = new IntRange(1, MAXIMUM_TIMEOUT_SECONDS, defaultSeconds);

        return (int) TimeUnit.SECONDS.toMillis(readOptionalInRange(properties, key, range));
    }

    private static int readFrameBytes(Properties properties, String key) throws ConfigException {
        IntRange range = new IntRange(1, MAXIMUM_MAX_FRAME_BYTES, DEFAULT_MAX_FRAME_BYTES);

        return readOptionalInRange(properties, key, range);
    }

    private static String readAccessKeyId(Properties properties) throws ConfigException {
        String accessKeyId = readRequired(properties, ACCESS_KEY_ID_KEY);
        if (!ACCESS_KEY_ID_FORMAT.matcher(accessKeyId).matches()) {
            throw new ConfigException(ACCESS_KEY_ID_KEY + INVALID_VALUE_MESSAGE);
        }

        return accessKeyId;
    }

    private static SecretKey readHmacKey(Function<String, String> environment, String variable)
            throws ConfigException {
        byte[] keyBytes = decodeKey(readEnvironment(environment, variable), variable);
        SecretKey hmacKey;
        try {
            requireMinimumKeyLength(keyBytes, variable);
            hmacKey = new SecretKeySpec(keyBytes, MessageSigner.ALGORITHM);
        } finally {
            Secret.wipe(keyBytes);
        }

        return hmacKey;
    }

    private static void requireMinimumKeyLength(byte[] keyBytes, String variable) throws ConfigException {
        if (keyBytes.length < MINIMUM_HMAC_KEY_BYTES) {
            throw new ConfigException(variable + TOO_SHORT_MESSAGE + MINIMUM_HMAC_KEY_BYTES + BYTES_SUFFIX);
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

    private static String readEnvironment(Function<String, String> environment, String variable)
            throws ConfigException {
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
