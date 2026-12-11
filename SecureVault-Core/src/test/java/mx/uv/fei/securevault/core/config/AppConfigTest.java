package mx.uv.fei.securevault.core.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AppConfigTest {

    private static final String URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";

    @TempDir
    Path folder;

    private Path write(String content) throws IOException {
        Path file = folder.resolve("config.properties");
        Files.write(file, content.getBytes(StandardCharsets.UTF_8));
        return file;
    }

    private String validProperties() {
        return "server.port=9443\ndb.url=" + URL + "\ndb.user=securevault_app\n";
    }

    private Function<String, String> environmentWith(String password) {
        return Collections.singletonMap(AppConfig.DB_PASSWORD_VARIABLE, password)::get;
    }

    private Function<String, String> emptyEnvironment() {
        return Collections.<String, String>emptyMap()::get;
    }

    @Test
    void loadsPropertiesAndPasswordFromEnvironment() throws IOException {
        Path file = write(validProperties());
        AppConfig config = AppConfig.load(file.toString(), environmentWith("secret"));
        assertEquals(9443, config.getServerPort());
        assertEquals(URL, config.getDatabaseUrl());
        assertEquals("securevault_app", config.getDatabaseUser());
        assertArrayEquals("secret".toCharArray(), config.copyDatabasePassword());
    }

    @Test
    void failsWhenEnvironmentVariableIsMissing() throws IOException {
        Path file = write(validProperties());
        IOException error = assertThrows(IOException.class,
                () -> AppConfig.load(file.toString(), emptyEnvironment()));
        assertTrue(error.getMessage().contains(AppConfig.DB_PASSWORD_VARIABLE));
    }

    @Test
    void failsWhenEnvironmentVariableIsEmpty() throws IOException {
        Path file = write(validProperties());
        assertThrows(IOException.class, () -> AppConfig.load(file.toString(), environmentWith("")));
    }

    @Test
    void failsWhenFileDoesNotExist() {
        Path file = folder.resolve("missing.properties");
        assertThrows(IOException.class, () -> AppConfig.load(file.toString(), environmentWith("secret")));
    }

    @Test
    void failsWhenPortIsNotANumber() throws IOException {
        Path file = write("server.port=abc\ndb.url=" + URL + "\ndb.user=securevault_app\n");
        assertThrows(IOException.class, () -> AppConfig.load(file.toString(), environmentWith("secret")));
    }

    @Test
    void failsWhenPortIsOutOfRange() throws IOException {
        Path file = write("server.port=70000\ndb.url=" + URL + "\ndb.user=securevault_app\n");
        assertThrows(IOException.class, () -> AppConfig.load(file.toString(), environmentWith("secret")));
    }

    @Test
    void failsWhenUrlIsNotMysql() throws IOException {
        Path file = write("server.port=9443\ndb.url=jdbc:postgresql://127.0.0.1/x\ndb.user=securevault_app\n");
        assertThrows(IOException.class, () -> AppConfig.load(file.toString(), environmentWith("secret")));
    }

    @Test
    void failsWhenUserIsMissing() throws IOException {
        Path file = write("server.port=9443\ndb.url=" + URL + "\n");
        assertThrows(IOException.class, () -> AppConfig.load(file.toString(), environmentWith("secret")));
    }

    @Test
    void clearSecretsZeroesThePassword() throws IOException {
        Path file = write(validProperties());
        AppConfig config = AppConfig.load(file.toString(), environmentWith("secret"));
        config.clearSecrets();
        assertArrayEquals(new char[6], config.copyDatabasePassword());
    }
}
