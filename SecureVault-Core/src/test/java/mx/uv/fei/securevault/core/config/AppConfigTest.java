package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class AppConfigTest {

    private static final String CONFIG_FILE_NAME = "config.properties";
    private static final String MISSING_FILE_NAME = "missing.properties";
    private static final int VALID_PORT = 9443;
    private static final String VALID_URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String NON_MYSQL_URL = "jdbc:postgresql://127.0.0.1/securevault";
    private static final String VALID_USER = "securevault_app";
    private static final String VALID_PASSWORD = "secret";
    private static final String EMPTY_VALUE = "";
    private static final String NON_NUMERIC_PORT = "abc";
    private static final int OUT_OF_RANGE_PORT = 70000;
    private static final String LINE_SEPARATOR = "\n";
    private static final String KEY_VALUE_SEPARATOR = "=";

    @TempDir
    Path folder;

    @Test
    public void load_ValidFileAndPassword_ReadsServerPort() throws Exception {
        Path configFile = writeConfig(validProperties());

        AppConfig config = AppConfig.load(configFile.toString(), environmentWith(VALID_PASSWORD));

        assertEquals(VALID_PORT, config.getServerPort());
    }

    @Test
    public void load_ValidFileAndPassword_ReadsDatabaseUrl() throws Exception {
        Path configFile = writeConfig(validProperties());

        AppConfig config = AppConfig.load(configFile.toString(), environmentWith(VALID_PASSWORD));

        assertEquals(VALID_URL, config.getDatabaseSettings().getUrl());
    }

    @Test
    public void load_ValidFileAndPassword_ReadsDatabaseUser() throws Exception {
        Path configFile = writeConfig(validProperties());

        AppConfig config = AppConfig.load(configFile.toString(), environmentWith(VALID_PASSWORD));

        assertEquals(VALID_USER, config.getDatabaseSettings().getUser());
    }

    @Test
    public void load_ValidFileAndPassword_ReadsPasswordFromEnvironment() throws Exception {
        Path configFile = writeConfig(validProperties());

        AppConfig config = AppConfig.load(configFile.toString(), environmentWith(VALID_PASSWORD));

        assertArrayEquals(VALID_PASSWORD.toCharArray(), config.getDatabaseSettings().copyPassword());
    }

    @Test
    public void load_MissingPasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Function<String, String> environment = emptyEnvironment();

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    @Test
    public void load_EmptyPasswordVariable_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(validProperties());
        Function<String, String> environment = environmentWith(EMPTY_VALUE);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    @Test
    public void load_MissingFile_ThrowsConfigException() {
        Path missingFile = folder.resolve(MISSING_FILE_NAME);
        Function<String, String> environment = environmentWith(VALID_PASSWORD);

        assertThrows(ConfigException.class, () -> AppConfig.load(missingFile.toString(), environment));
    }

    @Test
    public void load_NonNumericPort_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(properties(NON_NUMERIC_PORT, VALID_URL, VALID_USER));
        Function<String, String> environment = environmentWith(VALID_PASSWORD);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    @Test
    public void load_PortOutOfRange_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(properties(String.valueOf(OUT_OF_RANGE_PORT), VALID_URL, VALID_USER));
        Function<String, String> environment = environmentWith(VALID_PASSWORD);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    @Test
    public void load_NonMysqlUrl_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(properties(String.valueOf(VALID_PORT), NON_MYSQL_URL, VALID_USER));
        Function<String, String> environment = environmentWith(VALID_PASSWORD);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    @Test
    public void load_MissingUser_ThrowsConfigException() throws Exception {
        Path configFile = writeConfig(properties(String.valueOf(VALID_PORT), VALID_URL, EMPTY_VALUE));
        Function<String, String> environment = environmentWith(VALID_PASSWORD);

        assertThrows(ConfigException.class, () -> AppConfig.load(configFile.toString(), environment));
    }

    @Test
    public void clearSecrets_LoadedConfig_ZeroesDatabasePassword() throws Exception {
        Path configFile = writeConfig(validProperties());
        AppConfig config = AppConfig.load(configFile.toString(), environmentWith(VALID_PASSWORD));

        config.clearSecrets();

        assertArrayEquals(new char[VALID_PASSWORD.length()], config.getDatabaseSettings().copyPassword());
    }

    private Path writeConfig(String content) throws IOException {
        Path configFile = folder.resolve(CONFIG_FILE_NAME);
        Files.write(configFile, content.getBytes(StandardCharsets.UTF_8));

        return configFile;
    }

    private String validProperties() {
        return properties(String.valueOf(VALID_PORT), VALID_URL, VALID_USER);
    }

    private String properties(String port, String url, String user) {
        return line(AppConfig.SERVER_PORT_KEY, port) + line(AppConfig.DB_URL_KEY, url) + line(AppConfig.DB_USER_KEY, user);
    }

    private String line(String key, String value) {
        return key + KEY_VALUE_SEPARATOR + value + LINE_SEPARATOR;
    }

    private Function<String, String> environmentWith(String password) {
        return Collections.singletonMap(AppConfig.DB_PASSWORD_VARIABLE, password)::get;
    }

    private Function<String, String> emptyEnvironment() {
        return Collections.<String, String>emptyMap()::get;
    }
}
