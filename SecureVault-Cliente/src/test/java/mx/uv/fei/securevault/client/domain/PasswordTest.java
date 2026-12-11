package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;


class PasswordTest {

    @Test
    void of_EmptyArray_ThrowsIllegalArgumentException() {
        char[] empty = new char[0];

        assertThrows(IllegalArgumentException.class, () -> Password.of(empty));
    }

    @Test
    void of_TooLongArray_ThrowsIllegalArgumentException() {
        char[] tooLong = new char[Password.MAX_LENGTH + 1];
        Arrays.fill(tooLong, 'a');

        assertThrows(IllegalArgumentException.class, () -> Password.of(tooLong));
    }

    @Test
    void readOnce_ValidPassword_ReturnsTypedCharacters() {
        Password password = Password.of(new char[] {'c', 'l', 'a', 'v', 'e'});

        char[] readCharacters = password.readOnce();

        assertArrayEquals(new char[] {'c', 'l', 'a', 'v', 'e'}, readCharacters);
    }

    @Test
    void readOnce_SecondRead_ThrowsIllegalStateException() {
        Password password = Password.of(new char[] {'c', 'l', 'a', 'v', 'e'});
        password.readOnce();

        assertThrows(IllegalStateException.class, password::readOnce);
    }

    @Test
    void readOnce_AfterClose_ThrowsIllegalStateException() {
        Password password = Password.of(new char[] {'c', 'l', 'a', 'v', 'e'});
        password.close();

        assertThrows(IllegalStateException.class, password::readOnce);
    }

    @Test
    void of_OriginalArrayWiped_KeepsOwnCopy() {
        char[] typed = {'c', 'l', 'a', 'v', 'e'};
        Password password = Password.of(typed);
        Arrays.fill(typed, '\0');

        char[] readCharacters = password.readOnce();

        assertArrayEquals(new char[] {'c', 'l', 'a', 'v', 'e'}, readCharacters);
    }

    @Test
    void toString_ValidPassword_ReturnsMask() {
        Password password = Password.of(new char[] {'c', 'l', 'a', 'v', 'e'});

        String text = password.toString();

        assertEquals("[PROTECTED]", text);
    }
}