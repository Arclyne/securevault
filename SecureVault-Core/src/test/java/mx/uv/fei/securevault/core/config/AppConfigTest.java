package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class AppConfigTest {

    private static final String CONFIG_FILE_NAME = "config.properties";
    private static final String MISSING_FILE_NAME = "missing.properties";
    private static final String VALID_HOST = "192.168.1.20";
    private static final String VALID_PORT = "9443";
    private static final String VALID_KEYSTORE = "core.p12";
    private static final String VALID_THREADS = "8";
    private static final String VALID_MAX_LINE_BYTES = "4096";
    private static final String VALID_READ_TIMEOUT = "10";
    private static final int EXPECTED_READ_TIMEOUT_MILLIS = 10000;
    private static final int DEFAULT_READ_TIMEOUT_MILLIS = 30000;
    private static final String VALID_URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String NON_MYSQL_URL = "jdbc:postgresql://127.0.0.1/securevault";
    private static final String VALID_USER = "securevault_app";
    private static final String DATABASE_PASSWORD = "secret";
    private static final String KEYSTORE_PASSWORD = "keystore-secret";
    private static final String EMPTY_VALUE = "";
    private static final String NON_NUMERIC_VALUE = "abc";
    private static final String OUT_OF_RANGE_PORT = "70000";
    private static final String ZERO = "0";
    private static final String LINE_SEPARATOR = "\n";
    private static final String KEY_VALUE_SEPARATOR = "=";
    private static final char FILLER = 'x';
    private static final char CLEARED_CHARACTER = '\0';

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
        properties.remove(AppConfig.SERVER_HOST_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(AppConfig.DEFAULT_HOST, config.getServerHost());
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

        assertArrayEquals(KEYSTORE_PASSWORD.toCharArray(), config.copyKeystorePassword());
    }

    @Test
    public void load_ValidFile_ReadsThreadCount() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_THREADS), config.getThreadCount());
    }

    @Test
    public void load_ValidFile_ReadsMaxLineBytes() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(Integer.parseInt(VALID_MAX_LINE_BYTES), config.getMaxLineBytes());
    }

    @Test
    public void load_ValidFile_ConvertsReadTimeoutToMillis() throws Exception {
        AppConfig config = loadValid(validProperties());

        assertEquals(EXPECTED_READ_TIMEOUT_MILLIS, config.getReadTimeoutMillis());
    }

    @Test
    public void load_MissingLimits_UsesDefaultReadTimeout() throws Exception {
        Map<String, String> properties = validProperties();
        properties.remove(AppConfig.SERVER_THREADS_KEY);
        properties.remove(AppConfig.SERVER_MAX_LINE_BYTES_KEY);
        properties.remove(AppConfig.SERVER_READ_TIMEOUT_KEY);

        AppConfig config = loadValid(properties);

        assertEquals(DEFAULT_READ_TIMEOUT_MILLIS, config.getReadTimeoutMillis());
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

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    @Test
    public void load_MissingDatabasePasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.remove(AppConfig.DB_PASSWORD_VARIABLE);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_EmptyDatabasePasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.put(AppConfig.DB_PASSWORD_VARIABLE, EMPTY_VALUE);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_MissingKeystorePasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Map<String, String> variables = validEnvironment();
        variables.remove(AppConfig.KEYSTORE_PASSWORD_VARIABLE);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), variables::get));
    }

    @Test
    public void load_MissingKeystorePath_ThrowsConfigException() throws Exception {
        assertInvalidWithout(AppConfig.SERVER_KEYSTORE_KEY);
    }

    @Test
    public void load_MissingFile_ThrowsConfigException() {
        Path missingFile = folder.resolve(MISSING_FILE_NAME);
        Function<String, String> environment = validEnvironment()::get;

        assertThrows(ConfigException.class, () -> AppConfig.load(missingFile.toString(), environment));
    }

    @Test
    public void load_NonNumericPort_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfig.SERVER_PORT_KEY, NON_NUMERIC_VALUE);
    }

    @Test
    public void load_PortOutOfRange_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfig.SERVER_PORT_KEY, OUT_OF_RANGE_PORT);
    }

    @Test
    public void load_ZeroThreads_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfig.SERVER_THREADS_KEY, ZERO);
    }

    @Test
    public void load_NonNumericMaxLineBytes_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfig.SERVER_MAX_LINE_BYTES_KEY, NON_NUMERIC_VALUE);
    }

    @Test
    public void load_NonMysqlUrl_ThrowsConfigException() throws Exception {
        assertInvalidWith(AppConfig.DB_URL_KEY, NON_MYSQL_URL);
    }

    @Test
    public void load_MissingDatabaseUser_ThrowsConfigException() throws Exception {
        assertInvalidWithout(AppConfig.DB_USER_KEY);
    }

    @Test
    public void clearSecrets_LoadedConfig_ZeroesDatabasePassword() throws Exception {
        AppConfig config = loadValid(validProperties());

        config.clearSecrets();

        assertArrayEquals(new char[DATABASE_PASSWORD.length()], config.copyDatabasePassword());
    }

    @Test
    public void clearSecrets_LoadedConfig_ZeroesKeystorePassword() throws Exception {
        AppConfig config = loadValid(validProperties());

        config.clearSecrets();

        assertArrayEquals(new char[KEYSTORE_PASSWORD.length()], config.copyKeystorePassword());
    }

    @Test
    public void clearKeystorePassword_LoadedConfig_ZeroesKeystorePassword() throws Exception {
        AppConfig config = loadValid(validProperties());

        config.clearKeystorePassword();

        assertArrayEquals(new char[KEYSTORE_PASSWORD.length()], config.copyKeystorePassword());
    }

    @Test
    public void clearKeystorePassword_LoadedConfig_KeepsDatabasePassword() throws Exception {
        AppConfig config = loadValid(validProperties());

        config.clearKeystorePassword();

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    @Test
    public void copyDatabasePassword_CopyModified_KeepsStoredPassword() throws Exception {
        AppConfig config = loadValid(validProperties());
        char[] copy = config.copyDatabasePassword();

        Arrays.fill(copy, FILLER);

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    @Test
    public void constructor_SourcePasswordCleared_KeepsOwnCopy() {
        char[] keystoreSource = KEYSTORE_PASSWORD.toCharArray();
        char[] databaseSource = DATABASE_PASSWORD.toCharArray();
        AppConfig config = new AppConfig(VALID_HOST, Integer.parseInt(VALID_PORT), VALID_KEYSTORE, keystoreSource,
                Integer.parseInt(VALID_THREADS), Integer.parseInt(VALID_MAX_LINE_BYTES), EXPECTED_READ_TIMEOUT_MILLIS,
                VALID_URL, VALID_USER, databaseSource);

        Arrays.fill(databaseSource, CLEARED_CHARACTER);

        assertArrayEquals(DATABASE_PASSWORD.toCharArray(), config.copyDatabasePassword());
    }

    private void assertInvalidWith(String key, String value) throws IOException {
        Map<String, String> properties = validProperties();
        properties.put(key, value);
        Path configFile = writeConfig(properties);
        Function<String, String> environment = validEnvironment()::get;

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    private void assertInvalidWithout(String key) throws IOException {
        Map<String, String> properties = validProperties();
        properties.remove(key);
        Path configFile = writeConfig(properties);
        Function<String, String> environment = validEnvironment()::get;

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    private AppConfig loadValid(Map<String, String> properties) throws IOException, ConfigException {
        Path configFile = writeConfig(properties);

        return AppConfig.load(configFile.toString(), validEnvironment()::get);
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
        properties.put(AppConfig.SERVER_HOST_KEY, VALID_HOST);
        properties.put(AppConfig.SERVER_PORT_KEY, VALID_PORT);
        properties.put(AppConfig.SERVER_KEYSTORE_KEY, VALID_KEYSTORE);
        properties.put(AppConfig.SERVER_THREADS_KEY, VALID_THREADS);
        properties.put(AppConfig.SERVER_MAX_LINE_BYTES_KEY, VALID_MAX_LINE_BYTES);
        properties.put(AppConfig.SERVER_READ_TIMEOUT_KEY, VALID_READ_TIMEOUT);
        properties.put(AppConfig.DB_URL_KEY, VALID_URL);
        properties.put(AppConfig.DB_USER_KEY, VALID_USER);

        return properties;
    }

    private Map<String, String> validEnvironment() {
        Map<String, String> variables = new HashMap<>();
        variables.put(AppConfig.DB_PASSWORD_VARIABLE, DATABASE_PASSWORD);
        variables.put(AppConfig.KEYSTORE_PASSWORD_VARIABLE, KEYSTORE_PASSWORD);

        return variables;
    }
}
