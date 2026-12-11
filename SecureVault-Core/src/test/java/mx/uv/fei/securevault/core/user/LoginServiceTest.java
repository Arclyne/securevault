package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.time.Instant;

import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.MutableClock;
import mx.uv.fei.securevault.core.security.TestHashers;
import mx.uv.fei.securevault.core.security.TestTotp;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class LoginServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final String WRONG_PASSWORD = "Operador1#2025";
    private static final String UNKNOWN_USER = "nadie";
    private static final Duration ONE_MINUTE = Duration.ofMinutes(1);
    private static final Duration FIFTEEN_MINUTES = Duration.ofMinutes(15);
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);
    private static final Duration ONE_STEP = Duration.ofSeconds(TotpVerifier.STEP_SECONDS);

    private InMemoryCredentialStore store;
    private MutableClock clock;
    private LoginService service;

    @BeforeEach
    public void createService() throws Exception {
        store = new InMemoryCredentialStore();
        clock = new MutableClock(NOW);
        service = new LoginService(store, TestHashers.standard(), TestTotp.secondFactor(), clock);
    }

    @Test
    public void login_RightPassword_ReturnsSuccess() throws Exception {
        assertEquals(LoginOutcome.SUCCESS, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_WrongPassword_ReturnsBadPassword() throws Exception {
        assertEquals(LoginOutcome.BAD_PASSWORD, login(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD));
    }

    @Test
    public void login_UnknownUser_ReturnsUnknownUser() throws Exception {
        assertEquals(LoginOutcome.UNKNOWN_USER, login(UNKNOWN_USER, InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_UnknownUserWithSaturatedHasher_ReturnsBusy() throws Exception {
        LoginService saturated = new LoginService(store, TestHashers.saturated(), TestTotp.secondFactor(), clock);

        LoginOutcome outcome = saturated.login(Username.of(UNKNOWN_USER),
                Password.of(InMemoryCredentialStore.PASSWORD.toCharArray()), currentCode()).getOutcome();

        assertEquals(LoginOutcome.BUSY, outcome);
    }

    @Test
    public void login_SaturatedHasher_KeepsFailureCounter() throws Exception {
        LoginService saturated = new LoginService(store, TestHashers.saturated(), TestTotp.secondFactor(), clock);

        saturated.login(Username.of(InMemoryCredentialStore.ACTIVE_USER), Password.of(WRONG_PASSWORD.toCharArray()),
                currentCode());

        assertEquals(0, failedAttempts());
    }

    @Test
    public void login_InactiveUserWithRightPassword_ReturnsInactive() throws Exception {
        assertEquals(LoginOutcome.INACTIVE, login(InMemoryCredentialStore.INACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_FourthFailure_ReturnsBadPassword() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 2);

        assertEquals(LoginOutcome.BAD_PASSWORD, login(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD));
    }

    @Test
    public void login_FifthFailure_ReturnsAccountLocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        assertEquals(LoginOutcome.ACCOUNT_LOCKED, login(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD));
    }

    @Test
    public void login_RightPasswordWhileLocked_ReturnsLocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertEquals(LoginOutcome.LOCKED, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_FailureWhileLocked_KeepsFailureCounter() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        login(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD);

        assertEquals(LockoutPolicy.LOCK_THRESHOLD, failedAttempts());
    }

    @Test
    public void login_RightPasswordAfterLockExpires_ReturnsSuccess() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);
        clock.setInstant(NOW.plus(ONE_MINUTE));

        assertEquals(LoginOutcome.SUCCESS, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_Success_ResetsFailureCounter() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        login(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);

        assertEquals(0, failedAttempts());
    }

    @Test
    public void login_LockSetByStore_ReturnsLocked() throws Exception {
        store.lockUntil(InMemoryCredentialStore.ACTIVE_USER, NOW.plus(FIFTEEN_MINUTES));

        assertEquals(LoginOutcome.LOCKED, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_RightPasswordLosingRaceToLock_ReturnsLocked() throws Exception {
        store.loseNextSuccessRace();

        assertEquals(LoginOutcome.LOCKED, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_WrongTotpCode_ReturnsBadTotp() throws Exception {
        assertEquals(LoginOutcome.BAD_TOTP, loginWithCode(InMemoryCredentialStore.PASSWORD, laterCode()));
    }

    @Test
    public void login_WrongTotpCode_CountsFailure() throws Exception {
        loginWithCode(InMemoryCredentialStore.PASSWORD, laterCode());

        assertEquals(1, failedAttempts());
    }

    @Test
    public void login_FifthFailureByTotp_ReturnsAccountLocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        assertEquals(LoginOutcome.ACCOUNT_LOCKED, loginWithCode(InMemoryCredentialStore.PASSWORD, laterCode()));
    }

    @Test
    public void login_ReusedTotpCode_ReturnsBadTotp() throws Exception {
        login(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);

        assertEquals(LoginOutcome.BAD_TOTP, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_WrongPassword_LeavesTotpCodeUnused() throws Exception {
        login(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD);

        assertEquals(LoginOutcome.SUCCESS, login(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_UserWithoutTotpSecret_ReturnsBadTotp() throws Exception {
        assertEquals(LoginOutcome.BAD_TOTP, login(InMemoryCredentialStore.USER_WITHOUT_TOTP,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_PreviousStepCode_ReturnsSuccess() throws Exception {
        assertEquals(LoginOutcome.SUCCESS, loginWithCode(InMemoryCredentialStore.PASSWORD,
                codeAt(NOW.minus(ONE_STEP))));
    }

    @Test
    public void login_NextStepCode_ReturnsSuccess() throws Exception {
        assertEquals(LoginOutcome.SUCCESS, loginWithCode(InMemoryCredentialStore.PASSWORD,
                codeAt(NOW.plus(ONE_STEP))));
    }

    @Test
    public void login_PreviousStepCodeAfterCurrentStepUsed_ReturnsBadTotp() throws Exception {
        login(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);

        assertEquals(LoginOutcome.BAD_TOTP, loginWithCode(InMemoryCredentialStore.PASSWORD,
                codeAt(NOW.minus(ONE_STEP))));
    }

    @Test
    public void login_LockedAccount_LeavesTotpStepUntouched() throws Exception {
        store.lockUntil(InMemoryCredentialStore.ACTIVE_USER, NOW.plus(FIFTEEN_MINUTES));

        login(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);

        assertEquals(0, store.getTotpStepRequests());
    }

    @Test
    public void login_InactiveUser_LeavesTotpStepUntouched() throws Exception {
        login(InMemoryCredentialStore.INACTIVE_USER, InMemoryCredentialStore.PASSWORD);

        assertEquals(0, store.getTotpStepRequests());
    }

    @Test
    public void login_CopiedTotpSecret_ReturnsUnreadableTotpSecret() throws Exception {
        assertEquals(LoginOutcome.UNREADABLE_TOTP_SECRET, login(InMemoryCredentialStore.USER_WITH_COPIED_SECRET,
                InMemoryCredentialStore.PASSWORD));
    }

    @Test
    public void login_CopiedTotpSecret_CountsFailure() throws Exception {
        login(InMemoryCredentialStore.USER_WITH_COPIED_SECRET, InMemoryCredentialStore.PASSWORD);

        assertEquals(1, failedAttemptsOf(InMemoryCredentialStore.USER_WITH_COPIED_SECRET));
    }

    private LoginOutcome login(String username, String password) throws Exception {
        return service.login(Username.of(username), Password.of(password.toCharArray()), currentCode()).getOutcome();
    }

    private LoginOutcome loginWithCode(String password, TotpCode code) throws Exception {
        return service.login(Username.of(InMemoryCredentialStore.ACTIVE_USER), Password.of(password.toCharArray()),
                code).getOutcome();
    }

    private TotpCode currentCode() throws Exception {
        return TotpCode.of(TestTotp.codeAt(clock.instant()));
    }

    private TotpCode laterCode() throws Exception {
        return TotpCode.of(TestTotp.codeAt(clock.instant().plus(TEN_MINUTES)));
    }

    private TotpCode codeAt(Instant instant) throws Exception {
        return TotpCode.of(TestTotp.codeAt(instant));
    }

    private void failTimes(int times) throws Exception {
        for (int attempt = 0; attempt < times; attempt++) {
            login(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD);
        }
    }

    private int failedAttempts() throws Exception {
        return failedAttemptsOf(InMemoryCredentialStore.ACTIVE_USER);
    }

    private int failedAttemptsOf(String username) throws Exception {
        return store.findCredentials(Username.of(username)).map(UserCredentials::getFailedAttempts)
                .orElseThrow(IllegalStateException::new);
    }
}
