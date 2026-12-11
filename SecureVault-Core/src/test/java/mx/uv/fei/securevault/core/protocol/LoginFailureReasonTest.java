package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import mx.uv.fei.securevault.core.user.LoginOutcome;
import org.junit.jupiter.api.Test;


public class LoginFailureReasonTest {

    @Test
    public void of_AccountLocked_ReturnsAccountLocked() {
        assertEquals(LoginFailureReason.ACCOUNT_LOCKED, LoginFailureReason.of(LoginOutcome.ACCOUNT_LOCKED));
    }

    @Test
    public void of_Success_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> LoginFailureReason.of(LoginOutcome.SUCCESS));
    }

    @Test
    public void of_Busy_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> LoginFailureReason.of(LoginOutcome.BUSY));
    }
}
