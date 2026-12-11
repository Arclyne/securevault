package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class UsernameTest {

    private static final String VALID_USERNAME = "operador1";
    private static final String UPPERCASE_USERNAME = "Operador1";
    private static final String TOO_SHORT_USERNAME = "op";
    private static final String TOO_LONG_USERNAME = "abcdefghijabcdefghijabcdefghij1";
    private static final String USERNAME_WITH_SPACE = "operador 1";
    private static final String USERNAME_WITH_QUOTE = "operador1'--";

    @Test
    public void of_ValidUsername_KeepsValue() {
        assertEquals(VALID_USERNAME, Username.of(VALID_USERNAME).getValue());
    }

    @Test
    public void of_Uppercase_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Username.of(UPPERCASE_USERNAME));
    }

    @Test
    public void of_TooShort_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Username.of(TOO_SHORT_USERNAME));
    }

    @Test
    public void of_TooLong_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Username.of(TOO_LONG_USERNAME));
    }

    @Test
    public void of_Space_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Username.of(USERNAME_WITH_SPACE));
    }

    @Test
    public void of_SqlFragment_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Username.of(USERNAME_WITH_QUOTE));
    }

    @Test
    public void of_Null_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> Username.of(null));
    }
}
