package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.util.Arrays;

import org.junit.jupiter.api.Test;


public class SecretTest {

    private static final String PASSWORD = "secret";
    private static final char FILLER = 'x';

    @Test
    public void wipe_StoredValue_ZeroesValue() {
        Secret secret = new Secret(PASSWORD.toCharArray());

        secret.wipe();

        assertArrayEquals(new char[PASSWORD.length()], secret.copyValue());
    }

    @Test
    public void copyValue_CopyModified_KeepsStoredValue() {
        Secret secret = new Secret(PASSWORD.toCharArray());
        char[] copy = secret.copyValue();

        Arrays.fill(copy, FILLER);

        assertArrayEquals(PASSWORD.toCharArray(), secret.copyValue());
    }

    @Test
    public void constructor_SourceWiped_KeepsOwnCopy() {
        char[] source = PASSWORD.toCharArray();
        Secret secret = new Secret(source);

        Secret.wipe(source);

        assertArrayEquals(PASSWORD.toCharArray(), secret.copyValue());
    }

    @Test
    public void wipe_CharacterArray_ZeroesArray() {
        char[] characters = PASSWORD.toCharArray();

        Secret.wipe(characters);

        assertArrayEquals(new char[PASSWORD.length()], characters);
    }
}
