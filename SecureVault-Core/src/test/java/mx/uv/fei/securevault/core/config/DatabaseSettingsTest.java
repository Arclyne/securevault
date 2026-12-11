package mx.uv.fei.securevault.core.config;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.util.Arrays;

import org.junit.jupiter.api.Test;


public class DatabaseSettingsTest {

    private static final String URL = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String USER = "securevault_app";
    private static final String PASSWORD = "secret";
    private static final char FILLER = 'x';
    private static final char CLEARED_CHARACTER = '\0';

    @Test
    public void copyPassword_CopyModified_KeepsOriginalPassword() {
        DatabaseSettings settings = new DatabaseSettings(URL, USER, PASSWORD.toCharArray());
        char[] copy = settings.copyPassword();

        Arrays.fill(copy, FILLER);

        assertArrayEquals(PASSWORD.toCharArray(), settings.copyPassword());
    }

    @Test
    public void constructor_SourceArrayCleared_KeepsOwnPassword() {
        char[] source = PASSWORD.toCharArray();
        DatabaseSettings settings = new DatabaseSettings(URL, USER, source);

        Arrays.fill(source, CLEARED_CHARACTER);

        assertArrayEquals(PASSWORD.toCharArray(), settings.copyPassword());
    }

    @Test
    public void clearPassword_StoredPassword_ZeroesPassword() {
        DatabaseSettings settings = new DatabaseSettings(URL, USER, PASSWORD.toCharArray());

        settings.clearPassword();

        assertArrayEquals(new char[PASSWORD.length()], settings.copyPassword());
    }
}
