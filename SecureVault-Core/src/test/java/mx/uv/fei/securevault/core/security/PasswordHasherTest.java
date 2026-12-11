package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.concurrent.Semaphore;

import mx.uv.fei.securevault.core.domain.Password;
import org.junit.jupiter.api.Test;


public class PasswordHasherTest {

    private static final String WRONG_PASSWORD = "Operador1#2025";
    private static final int NO_PERMITS = 0;
    private static final long NO_WAIT_MILLIS = 0L;

    private final PasswordHasher hasher = new PasswordHasher(
            new Semaphore(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES), PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);

    @Test
    public void verify_DemoPassword_ReturnsMatch() throws Exception {
        PasswordCheck check = hasher.verify(passwordOf(TestPasswords.OPERATOR_PASSWORD),
                TestPasswords.operatorStoredPassword());

        assertEquals(PasswordCheck.MATCH, check);
    }

    @Test
    public void verify_WrongPassword_ReturnsMismatch() throws Exception {
        PasswordCheck check = hasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        assertEquals(PasswordCheck.MISMATCH, check);
    }

    @Test
    public void verify_NoPermitAvailable_ReturnsBusy() throws Exception {
        PasswordHasher saturatedHasher = new PasswordHasher(new Semaphore(NO_PERMITS), NO_WAIT_MILLIS);

        PasswordCheck check = saturatedHasher.verify(passwordOf(TestPasswords.OPERATOR_PASSWORD),
                TestPasswords.operatorStoredPassword());

        assertEquals(PasswordCheck.BUSY, check);
    }

    @Test
    public void verify_AnyPassword_ReleasesPermit() throws Exception {
        Semaphore permits = new Semaphore(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES);
        PasswordHasher countingHasher = new PasswordHasher(permits, NO_WAIT_MILLIS);

        countingHasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        assertEquals(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES, permits.availablePermits());
    }

    @Test
    public void verify_AnyPassword_LeavesPasswordUsable() throws Exception {
        Password password = passwordOf(TestPasswords.OPERATOR_PASSWORD);

        hasher.verify(password, TestPasswords.operatorStoredPassword());

        assertArrayEquals(TestPasswords.OPERATOR_PASSWORD.toCharArray(), password.copyCharacters());
    }

    private Password passwordOf(String text) {
        return Password.of(text.toCharArray());
    }
}
