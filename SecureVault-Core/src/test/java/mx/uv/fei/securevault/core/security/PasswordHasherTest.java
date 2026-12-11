package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.Semaphore;

import mx.uv.fei.securevault.core.domain.Password;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;


public class PasswordHasherTest {

    private static final String WRONG_PASSWORD = "Operador1#2025";
    private static final int NO_PERMITS = 0;
    private static final int SINGLE_PERMIT = 1;
    private static final long NO_WAIT_MILLIS = 0L;
    private static final long RELEASE_DELAY_MILLIS = 200L;

    private final PasswordHasher hasher = new PasswordHasher(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES,
            PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);

    @AfterEach
    public void clearInterruption() {
        Thread.interrupted();
    }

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
    public void verify_SinglePermitUsedTwice_ReleasesPermitBetweenCalls() throws Exception {
        PasswordHasher singleHasher = new PasswordHasher(SINGLE_PERMIT, NO_WAIT_MILLIS);
        singleHasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        PasswordCheck check = singleHasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        assertEquals(PasswordCheck.MISMATCH, check);
    }

    @Test
    public void verify_PermitReleasedWhileWaiting_ComputesHash() throws Exception {
        Semaphore permits = new Semaphore(NO_PERMITS);
        PasswordHasher waitingHasher = new PasswordHasher(permits, PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);
        releaseLater(permits);

        PasswordCheck check = waitingHasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        assertEquals(PasswordCheck.MISMATCH, check);
    }

    @Test
    public void verify_InterruptedWhileWaiting_ReturnsBusy() throws Exception {
        PasswordHasher waitingHasher = new PasswordHasher(new Semaphore(NO_PERMITS),
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);
        Thread.currentThread().interrupt();

        PasswordCheck check = waitingHasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        assertEquals(PasswordCheck.BUSY, check);
    }

    @Test
    public void verify_InterruptedWhileWaiting_KeepsInterruptFlag() throws Exception {
        PasswordHasher waitingHasher = new PasswordHasher(new Semaphore(NO_PERMITS),
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);
        Thread.currentThread().interrupt();

        waitingHasher.verify(passwordOf(WRONG_PASSWORD), TestPasswords.operatorStoredPassword());

        assertTrue(Thread.currentThread().isInterrupted());
    }

    @Test
    public void verify_AnyPassword_LeavesPasswordUsable() throws Exception {
        Password password = passwordOf(TestPasswords.OPERATOR_PASSWORD);

        hasher.verify(password, TestPasswords.operatorStoredPassword());

        assertArrayEquals(TestPasswords.OPERATOR_PASSWORD.toCharArray(), password.copyCharacters());
    }

    @Test
    public void constructor_NoConcurrentHashes_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class,
                () -> new PasswordHasher(NO_PERMITS, PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS));
    }

    private void releaseLater(Semaphore permits) {
        Thread releaser = new Thread(() -> {
            try {
                Thread.sleep(RELEASE_DELAY_MILLIS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            permits.release();
        });
        releaser.setDaemon(true);
        releaser.start();
    }

    private Password passwordOf(String text) {
        return Password.of(text.toCharArray());
    }
}
