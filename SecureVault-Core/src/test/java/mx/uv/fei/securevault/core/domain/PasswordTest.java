package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;

import mx.uv.fei.securevault.core.security.Secret;
import org.junit.jupiter.api.Test;


public class PasswordTest {

    private static final char[] DEMO_PASSWORD = "Operador1#2026".toCharArray();
    private static final char FILLER = 'x';
    private static final String MASK = "[PROTECTED]";

    @Test
    public void of_EmptyCharacters_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Password.of(new char[0]));
    }

    @Test
    public void of_OverMaximumLength_ThrowsIllegalArgumentException() {
        char[] oversized = filled(Password.MAX_LENGTH + 1);

        assertThrows(IllegalArgumentException.class, () -> Password.of(oversized));
    }

    @Test
    public void of_MaximumLength_KeepsCharacters() {
        char[] longest = filled(Password.MAX_LENGTH);

        assertArrayEquals(longest, Password.of(longest).copyCharacters());
    }

    @Test
    public void of_Null_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Password.of(null));
    }

    @Test
    public void of_CallerWipesOriginal_KeepsOwnCopy() {
        char[] original = Arrays.copyOf(DEMO_PASSWORD, DEMO_PASSWORD.length);
        Password password = Password.of(original);

        Secret.wipe(original);

        assertArrayEquals(DEMO_PASSWORD, password.copyCharacters());
    }

    @Test
    public void copyCharacters_AfterClose_ThrowsIllegalStateException() {
        Password password = Password.of(DEMO_PASSWORD);

        password.close();

        assertThrows(IllegalStateException.class, password::copyCharacters);
    }

    @Test
    public void toString_AnyPassword_HidesCharacters() {
        assertEquals(MASK, Password.of(DEMO_PASSWORD).toString());
    }

    private char[] filled(int length) {
        char[] characters = new char[length];
        Arrays.fill(characters, FILLER);

        return characters;
    }
}
