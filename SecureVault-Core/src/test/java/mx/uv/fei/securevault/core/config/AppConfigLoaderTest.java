package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class AppConfigLoaderTest {

    private static final String CONFIG_FILE_NAME = "config.properties";
    private static final String MISSING_FILE_NAME = "missing.properties";
    private static final String VALID_HOST = "192.168.1.20";
    private static final String VALID_PORT = "9443";
    private static final String VALID_KEYSTORE = "core.p12";
    private static final String VALID_THREADS = "8";
    private static final String VALID_MAX_LINE_BYTES = "4096";
    private static final String VALID_LARGE_LINE_THRESHOLD = "1024";
    private static final String VALID_MAX_LARGE_REQUESTS = "3";
    private static final String THREAD_COUNT_LARGE_REQUESTS = "8";
    private static final String ABOVE_THREAD_COUNT_LARGE_REQUESTS = "9";
    private static final int MAXIMUM_MAX_LINE_BYTES = 8 * 1024 * 1024;
    private static final String VALID_REQUEST_TIMEOUT = "10";
    private static final int EXPECTED_REQUEST_TIMEOUT_MILLIS = 10000;
    private static final int DEFAULT_REQUEST_TIMEOUT_MILLIS = 30000;
    private static final String VALID_CONNECTION_LIFETIME = "120";
    private static final int EXPECTED_CONNECTION_LIFETIME_MILLIS = 120000;
    private static final int DEFAULT_CONNECTION_LIFETIME_MILLIS = 600000;
    private static final String VALID_CLOCK_SKEW = "45";
    private static final String NEGATIVE_CLOCK_SKEW = "-5";
    private static final String AUDIT_LOG_KEY = "YXVkaXQtbG9nLWtleS1mb3ItdGVzdHMtMzItYnl0ZXMtbG9uZw==";
    private static final String AUDIT_ANCHOR_FILE = "audit/security-log.anchor";
    private static final String VALID_URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String NON_MYSQL_URL = "jdbc:postgresql://127.0.0.1/securevault";
    private static final String VALID_USER = "securevault_app";
    private static final String DATABASE_PASSWORD = "secret";
    private static final String KEYSTORE_PASSWORD = "keystore-secret";
    private static final String VALID_ACCESS_KEY_ID = "proxy-01";
    private static final String INVALID_ACCESS_KEY_ID = "proxy 01";
    private static final String SHORT_PROXY_KEY = "c2hvcnQta2V5";
    private static final String NOT_BASE64_PROXY_KEY = "%%%not-base64%%%";
    private static final int LIMITED_POLICY_KEY_BITS = 128;
    private static final String EMPTY_VALUE = "";
    private static final String NON_NUMERIC_VALUE = "abc";
    private static final String OUT_OF_RANGE_PORT = "70000";
    private static final String ZERO = "0";
    private static final String LINE_SEPARATOR = "\n";
    private static final String KEY_VALUE_SEPARATOR = "=";

    @TempDir
    Path folder;

    @Test
    public void load_ValidFile_ReadsServerHost() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(VALID_HOST, config.getServerHost());
    }

    @Test
    public void load_MissingHost_UsesLoopbackHost() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SERVER_HOST_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.DEFAULT_HOST, config.getServerHost());
    }

    @Test
    public void load_ValidFile_ReadsServerPort() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_PORT), config.getServerPort());
    }

    @Test
    public void load_ValidFile_ReadsKeystorePath() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(VALID_KEYSTORE, config.getKeystorePath());
    }

    @Test
    public void load_ValidEnvironment_ReadsKeystorePassword() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertArrayEquals(KEYSTORE_PASSWORD.toCharArray(), config.getKeystorePassword().copyValue());
    }

    @Test
    public void load_ValidFile_ReadsThreadCount() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_THREADS), config.getThreadCount());
    }

    @Test
    public void load_ValidFile_ReadsMaxLineBytes() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_MAX_LINE_BYTES), config.getLineLimits().getMaxLineBytes());
    }

    @Test
    public void load_ValidFile_ReadsLargeLineThreshold() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_LARGE_LINE_THRESHOLD), config.getLineLimits().getLargeLineThresholdBytes());
    }

    @Test
    public void load_ValidFile_ReadsMaxLargeRequests() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_MAX_LARGE_REQUESTS), config.getMaxLargeRequests());
    }

    @Test
    public void load_MissingMaxLineBytes_UsesThreeMebibytes() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SERVER_MAX_LINE_BYTES_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.DEFAULT_MAX_LINE_BYTES, config.getLineLimits().getMaxLineBytes());
    }

    @Test
    public void load_MissingLargeLineThreshold_UsesDefaultThreshold() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SERVER_LARGE_LINE_THRESHOLD_KEY);
        properties.remove(AppConfigLoader.SERVER_MAX_LINE_BYTES_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.DEFAULT_LARGE_LINE_THRESHOLD_BYTES,
                config.getLineLimits().getLargeLineThresholdBytes());
    }

    @Test
    public void load_MissingMaxLargeRequests_UsesDefaultMaxLargeRequests() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SERVER_MAX_LARGE_REQUESTS_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.DEFAULT_MAX_LARGE_REQUESTS, config.getMaxLargeRequests());
    }

    @Test
    public void load_MaxLineBytesAtMaximum_ReadsMaxLineBytes() throws Exception {
        Map<String, String> properties = validProperties();
        properties.put(AppConfigLoader.SERVER_MAX_LINE_BYTES_KEY, String.valueOf(MAXIMUM_MAX_LINE_BYTES));

        AppConfig config = loadValid(properties);

        assertEquals(MAXIMUM_MAX_LINE_BYTES, config.getLineLimits().getMaxLineBytes());
    }

    @Test
    public void load_MaxLineBytesAboveMaximum_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_MAX_LINE_BYTES_KEY, String.valueOf(MAXIMUM_MAX_LINE_BYTES + 1));
    }

    @Test
    public void load_ThresholdEqualToMaxLineBytes_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_LARGE_LINE_THRESHOLD_KEY, VALID_MAX_LINE_BYTES);
    }

    @Test
    public void load_ZeroLargeLineThreshold_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_LARGE_LINE_THRESHOLD_KEY, ZERO);
    }

    @Test
    public void load_MaxLargeRequestsEqualToThreads_ReadsMaxLargeRequests() throws Exception {
        Map<String, String> properties = validProperties();
        properties.put(AppConfigLoader.SERVER_MAX_LARGE_REQUESTS_KEY, THREAD_COUNT_LARGE_REQUESTS);

        AppConfig config = loadValid(properties);

        assertEquals(Integer.parseInt(VALID_THREADS), config.getMaxLargeRequests());
    }

    @Test
    public void load_MaxLargeRequestsAboveThreads_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_MAX_LARGE_REQUESTS_KEY, ABOVE_THREAD_COUNT_LARGE_REQUESTS);
    }

    @Test
    public void load_ZeroMaxLargeRequests_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_MAX_LARGE_REQUESTS_KEY, ZERO);
    }

    @Test
    public void load_ValidFile_ConvertsRequestTimeoutToMillis() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(EXPECTED_REQUEST_TIMEOUT_MILLIS, config.getRequestTimeoutMillis());
    }

    @Test
    public void load_MissingLimits_UsesDefaultRequestTimeout() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SERVER_REQUEST_TIMEOUT_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(DEFAULT_REQUEST_TIMEOUT_MILLIS, config.getRequestTimeoutMillis());
    }

    @Test
    public void load_ValidFile_ConvertsConnectionLifetimeToMillis() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(EXPECTED_CONNECTION_LIFETIME_MILLIS, config.getConnectionLifetimeMillis());
    }

    @Test
    public void load_MissingLifetime_UsesDefaultConnectionLifetime() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SERVER_CONNECTION_LIFETIME_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(DEFAULT_CONNECTION_LIFETIME_MILLIS, config.getConnectionLifetimeMillis());
    }

    @Test
    public void load_ZeroConnectionLifetime_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_CONNECTION_LIFETIME_KEY, ZERO);
    }

    @Test
    public void load_ValidFile_ReadsDatabaseUrl() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(VALID_URL, config.getDatabaseUrl());
    }

    @Test
    public void load_ValidFile_ReadsDatabaseUser() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(VALID_USER, config.getDatabaseUser());
    }

    @Test
    public void load_ValidEnvironment_ReadsDatabasePassword() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.getDatabasePassword().copyValue());
    }

    @Test
    public void load_MissingDatabasePasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.remove(AppConfigLoader.DB_PASSWORD_VARIABLE);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_EmptyDatabasePasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.put(AppConfigLoader.DB_PASSWORD_VARIABLE, EMPTY_VALUE);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_MissingKeystorePasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.remove(AppConfigLoader.KEYSTORE_PASSWORD_VARIABLE);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_ValidFile_ReadsProxyAccessKeyId() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(VALID_ACCESS_KEY_ID, config.getProxyAccessKeyId().getValue());
    }

    @Test
    public void load_ValidEnvironment_ReadsProxyKey() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertArrayEquals(TestProxySigner.key().getEncoded(), config.getProxyKey().getEncoded());
    }

    @Test
    public void load_ValidFile_ReadsProxyMaxClockSkew() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_CLOCK_SKEW), config.getProxyMaxClockSkewSeconds());
    }

    @Test
    public void load_MissingClockSkew_UsesDefaultClockSkew() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.PROXY_MAX_CLOCK_SKEW_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.DEFAULT_PROXY_MAX_CLOCK_SKEW_SECONDS, config.getProxyMaxClockSkewSeconds());
    }

    @Test
    public void load_ZeroClockSkew_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.PROXY_MAX_CLOCK_SKEW_KEY, ZERO);
    }

    @Test
    public void load_NegativeClockSkew_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.PROXY_MAX_CLOCK_SKEW_KEY, NEGATIVE_CLOCK_SKEW);
    }

    @Test
    public void load_ClockSkewAboveMaximum_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.PROXY_MAX_CLOCK_SKEW_KEY,
                String.valueOf(AppConfigLoader.MAXIMUM_PROXY_MAX_CLOCK_SKEW_SECONDS + 1));
    }

    @Test
    public void load_ClockSkewAtMaximum_ReadsClockSkew() throws Exception {
        Map<String, String> properties = validProperties();
        properties.put(AppConfigLoader.PROXY_MAX_CLOCK_SKEW_KEY,
                String.valueOf(AppConfigLoader.MAXIMUM_PROXY_MAX_CLOCK_SKEW_SECONDS));

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.MAXIMUM_PROXY_MAX_CLOCK_SKEW_SECONDS, config.getProxyMaxClockSkewSeconds());
    }

    @Test
    public void load_ValidEnvironment_ReadsSecurityLogKey() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertArrayEquals(Base64.getDecoder().decode(AUDIT_LOG_KEY), config.getSecurityLogKey().getEncoded());
    }

    @Test
    public void load_MissingSecurityLogKeyVariable_ThrowsConfigException() throws Exception {
        assertInvalidWithoutVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE);
    }

    @Test
    public void load_ShortSecurityLogKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE, SHORT_PROXY_KEY);
    }

    @Test
    public void load_ValidEnvironment_ReadsDataKey() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertArrayEquals(TestSecretKeys.dataKey().getEncoded(), config.getDataKey().getEncoded());
    }

    @Test
    public void load_ValidEnvironment_BuildsAesDataKey() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(FieldCipher.ALGORITHM, config.getDataKey().getAlgorithm());
    }

    @Test
    public void load_MissingDataKeyVariable_ThrowsConfigException() throws Exception {
        assertInvalidWithoutVariable(AppConfigLoader.DATA_KEY_VARIABLE);
    }

    @Test
    public void load_DataKeyOneByteShort_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.DATA_KEY_VARIABLE, encodedKeyOf(FieldCipher.KEY_BYTES - 1));
    }

    @Test
    public void load_DataKeyOneByteLong_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.DATA_KEY_VARIABLE, encodedKeyOf(FieldCipher.KEY_BYTES + 1));
    }

    @Test
    public void load_DataKeyNotBase64_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.DATA_KEY_VARIABLE, NOT_BASE64_PROXY_KEY);
    }

    @Test
    public void requireAesKeySupport_LimitedPolicy_ThrowsConfigException() {
        assertThrows(ConfigException.class, () -> AppConfigLoader.requireAesKeySupport(LIMITED_POLICY_KEY_BITS));
    }

    @Test
    public void requireAesKeySupport_PolicyAllowingDataKey_DoesNotThrow() {
        assertDoesNotThrow(() -> AppConfigLoader.requireAesKeySupport(FieldCipher.KEY_BITS));
    }

    @Test
    public void load_SecurityLogKeyEqualToProxyKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE, TestProxySigner.ENCODED_KEY);
    }

    @Test
    public void load_TokenKeyEqualToProxyKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.TOKEN_KEY_VARIABLE, TestProxySigner.ENCODED_KEY);
    }

    @Test
    public void load_TokenKeyEqualToSecurityLogKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.TOKEN_KEY_VARIABLE, AUDIT_LOG_KEY);
    }

    @Test
    public void load_ProxyKeyEqualToDataKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.PROXY_KEY_VARIABLE, TestSecretKeys.ENCODED_DATA_KEY);
    }

    @Test
    public void load_SecurityLogKeyEqualToDataKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE, TestSecretKeys.ENCODED_DATA_KEY);
    }

    @Test
    public void load_TokenKeyEqualToDataKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.TOKEN_KEY_VARIABLE, TestSecretKeys.ENCODED_DATA_KEY);
    }

    @Test
    public void load_ValidEnvironment_ReadsTokenKey() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertArrayEquals(TestSecretKeys.tokenKey().getEncoded(), config.getTokenKey().getEncoded());
    }

    @Test
    public void load_TokenKeyOfMinimumLength_ReadsTokenKey() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.put(AppConfigLoader.TOKEN_KEY_VARIABLE, encodedKeyOf(AppConfigLoader.MINIMUM_HMAC_KEY_BYTES));

        AppConfig config = AppConfigLoader.load(configFile.toString(), variables::get);

        assertEquals(AppConfigLoader.MINIMUM_HMAC_KEY_BYTES, config.getTokenKey().getEncoded().length);
    }

    @Test
    public void load_MissingTokenKeyVariable_ThrowsConfigException() throws Exception {
        assertInvalidWithoutVariable(AppConfigLoader.TOKEN_KEY_VARIABLE);
    }

    @Test
    public void load_ShortTokenKey_ThrowsConfigException() throws Exception {
        assertInvalidWithVariable(AppConfigLoader.TOKEN_KEY_VARIABLE, SHORT_PROXY_KEY);
    }

    @Test
    public void load_ValidFile_ReadsSecurityLogAnchorPath() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(AUDIT_ANCHOR_FILE, config.getSecurityLogAnchorPath());
    }

    @Test
    public void load_MissingAnchorPath_UsesDefaultAnchorPath() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfigLoader.SECURITY_LOG_ANCHOR_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfigLoader.DEFAULT_SECURITY_LOG_ANCHOR, config.getSecurityLogAnchorPath());
    }

    @Test
    public void load_MissingProxyAccessKeyId_ThrowsConfigException() throws Exception {
        assertInvalidWithout(AppConfigLoader.PROXY_ACCESS_KEY_ID_KEY);
    }

    @Test
    public void load_InvalidProxyAccessKeyId_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.PROXY_ACCESS_KEY_ID_KEY, INVALID_ACCESS_KEY_ID);
    }

    @Test
    public void load_MissingProxyKeyVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.remove(AppConfigLoader.PROXY_KEY_VARIABLE);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_ShortProxyKey_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.put(AppConfigLoader.PROXY_KEY_VARIABLE, SHORT_PROXY_KEY);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_ProxyKeyNotBase64_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.put(AppConfigLoader.PROXY_KEY_VARIABLE, NOT_BASE64_PROXY_KEY);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_MissingKeystorePath_ThrowsConfigException() throws Exception {
        assertInvalidWithout(AppConfigLoader.SERVER_KEYSTORE_KEY);
    }

    @Test
    public void load_MissingFile_ThrowsConfigException() {
        Path missingFile = folder.resolve(MISSING_FILE_NAME);
        Function<String, String> environment = validEnvironment()::get;

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(missingFile.toString(), environment));
    }

    @Test
    public void load_NonNumericPort_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_PORT_KEY, NON_NUMERIC_VALUE);
    }

    @Test
    public void load_PortOutOfRange_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_PORT_KEY, OUT_OF_RANGE_PORT);
    }

    @Test
    public void load_ZeroThreads_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_THREADS_KEY, ZERO);
    }

    @Test
    public void load_NonNumericMaxLineBytes_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.SERVER_MAX_LINE_BYTES_KEY, NON_NUMERIC_VALUE);
    }

    @Test
    public void load_NonMysqlUrl_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfigLoader.DB_URL_KEY, NON_MYSQL_URL);
    }

    @Test
    public void load_MissingDatabaseUser_ThrowsConfigException() throws Exception {
        assertInvalidWithout(AppConfigLoader.DB_USER_KEY);
    }

    private void assertInvalidWith(String key, String value) throws IOException {
        Map<String, String> properties = validProperties();
        properties.put(key, value);
        Path configFile = writeConfig(properties);
        Function<String, String> environment = validEnvironment()::get;

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), environment));
    }

    private void assertInvalidWithVariable(String variable, String value) throws IOException {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.put(variable, value);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    private void assertInvalidWithoutVariable(String variable) throws IOException {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.remove(variable);

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), variables::get));
    }

    private void assertInvalidWithout(String key) throws IOException {
        Map<String, String> properties = validProperties();
        properties.remove(key);
        Path configFile = writeConfig(properties);
        Function<String, String> environment = validEnvironment()::get;

        assertThrows(ConfigException.class, () -> AppConfigLoader.load(configFile.toString(), environment));
    }

    private static String encodedKeyOf(int length) {
        return Base64.getEncoder().encodeToString(new byte[length]);
    }

    private AppConfig loadValid(Map<String, String> properties) throws IOException, ConfigException {
        Path configFile = writeConfig(properties);

        return AppConfigLoader.load(configFile.toString(), validEnvironment()::get);
    }

    private Path writeConfig(Map<String, String> properties) throws IOException {
        StringBuilder content = new StringBuilder();
        for (Map.Entry<String, String> property : properties.entrySet()) {
            content.append(property.getKey()).append(KEY_VALUE_SEPARATOR).append(property.getValue()).append(LINE_SEPARATOR);
        }
        Path configFile = folder.resolve(CONFIG_FILE_NAME);
        Files.write(configFile, content.toString().getBytes(StandardCharsets.UTF_8));

        return configFile;
    }

    private Map<String, String> validProperties() {
        Map<String, String> properties = new HashMap<>();
        properties.put(AppConfigLoader.SERVER_HOST_KEY, VALID_HOST);
        properties.put(AppConfigLoader.SERVER_PORT_KEY, VALID_PORT);
        properties.put(AppConfigLoader.SERVER_KEYSTORE_KEY, VALID_KEYSTORE);
        properties.put(AppConfigLoader.SERVER_THREADS_KEY, VALID_THREADS);
        properties.put(AppConfigLoader.SERVER_MAX_LINE_BYTES_KEY, VALID_MAX_LINE_BYTES);
        properties.put(AppConfigLoader.SERVER_LARGE_LINE_THRESHOLD_KEY, VALID_LARGE_LINE_THRESHOLD);
        properties.put(AppConfigLoader.SERVER_MAX_LARGE_REQUESTS_KEY, VALID_MAX_LARGE_REQUESTS);
        properties.put(AppConfigLoader.SERVER_REQUEST_TIMEOUT_KEY, VALID_REQUEST_TIMEOUT);
        properties.put(AppConfigLoader.SERVER_CONNECTION_LIFETIME_KEY, VALID_CONNECTION_LIFETIME);
        properties.put(AppConfigLoader.DB_URL_KEY, VALID_URL);
        properties.put(AppConfigLoader.DB_USER_KEY, VALID_USER);
        properties.put(AppConfigLoader.PROXY_ACCESS_KEY_ID_KEY, VALID_ACCESS_KEY_ID);
        properties.put(AppConfigLoader.PROXY_MAX_CLOCK_SKEW_KEY, VALID_CLOCK_SKEW);
        properties.put(AppConfigLoader.SECURITY_LOG_ANCHOR_KEY, AUDIT_ANCHOR_FILE);

        return properties;
    }

    private Map<String, String> validEnvironment() {
        Map<String, String> variables = new HashMap<>();
        variables.put(AppConfigLoader.DB_PASSWORD_VARIABLE, DATABASE_PASSWORD);
        variables.put(AppConfigLoader.KEYSTORE_PASSWORD_VARIABLE, KEYSTORE_PASSWORD);
        variables.put(AppConfigLoader.PROXY_KEY_VARIABLE, TestProxySigner.ENCODED_KEY);
        variables.put(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE, AUDIT_LOG_KEY);
        variables.put(AppConfigLoader.DATA_KEY_VARIABLE, TestSecretKeys.ENCODED_DATA_KEY);
        variables.put(AppConfigLoader.TOKEN_KEY_VARIABLE, TestSecretKeys.ENCODED_TOKEN_KEY);

        return variables;
    }
}
