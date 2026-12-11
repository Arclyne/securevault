package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.SQLException;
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


public class TotpConfirmationTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);
    private static final Duration FIFTEEN_MINUTES = Duration.ofMinutes(15);
    private static final Duration SIXTEEN_MINUTES = Duration.ofMinutes(16);
    private static final Duration ONE_STEP = Duration.ofSeconds(TotpVerifier.STEP_SECONDS);
    private static final String UNKNOWN_USER = "nadie";

    private InMemoryCredentialStore store;
    private MutableClock clock;
    private TotpConfirmation confirmation;

    @BeforeEach
    public void createConfirmation() throws Exception {
        store = new InMemoryCredentialStore();
        clock = new MutableClock(NOW);
        confirmation = new TotpConfirmation(store, TestTotp.secondFactor(), clock);
    }

    @Test
    public void confirm_CurrentCode_ReturnsConfirmed() throws Exception {
        assertEquals(ConfirmationOutcome.CONFIRMED, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_CurrentCode_RecordsOneStep() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(1, store.getTotpStepRequests());
    }

    @Test
    public void confirm_PreviousStepCode_ReturnsConfirmed() throws Exception {
        assertEquals(ConfirmationOutcome.CONFIRMED, confirm(InMemoryCredentialStore.AUTHORIZER,
                codeAt(NOW.minus(ONE_STEP))));
    }

    @Test
    public void confirm_WrongCode_ReturnsBadTotp() throws Exception {
        assertEquals(ConfirmationOutcome.BAD_TOTP, confirm(InMemoryCredentialStore.AUTHORIZER, laterCode()));
    }

    @Test
    public void confirm_WrongCode_CountsFailure() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, laterCode());

        assertEquals(1, failedAttemptsOf(InMemoryCredentialStore.AUTHORIZER));
    }

    @Test
    public void confirm_ReusedCode_ReturnsCodeAlreadyUsed() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(ConfirmationOutcome.CODE_ALREADY_USED, confirm(InMemoryCredentialStore.AUTHORIZER,
                currentCode()));
    }

    @Test
    public void confirm_ReusedCode_KeepsFailureCounter() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(0, failedAttemptsOf(InMemoryCredentialStore.AUTHORIZER));
    }

    @Test
    public void confirm_CodeUsedByLogin_ReturnsCodeAlreadyUsed() throws Exception {
        LoginService login = new LoginService(store, TestHashers.standard(), TestTotp.secondFactor(), clock);
        login.login(Username.of(InMemoryCredentialStore.AUTHORIZER),
                Password.of(InMemoryCredentialStore.PASSWORD.toCharArray()), currentCode());

        assertEquals(ConfirmationOutcome.CODE_ALREADY_USED, confirm(InMemoryCredentialStore.AUTHORIZER,
                currentCode()));
    }

    @Test
    public void confirm_FifthWrongCode_ReturnsAccountLocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        assertEquals(ConfirmationOutcome.ACCOUNT_LOCKED, confirm(InMemoryCredentialStore.AUTHORIZER, laterCode()));
    }

    @Test
    public void confirm_RightCodeAfterFifthWrongCode_ReturnsLocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertEquals(ConfirmationOutcome.LOCKED, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_RightCodeAfterLockExpires_ReturnsConfirmed() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);
        clock.setInstant(NOW.plus(SIXTEEN_MINUTES));

        assertEquals(ConfirmationOutcome.CONFIRMED, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_LockedAccount_ReturnsLocked() throws Exception {
        store.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(FIFTEEN_MINUTES));

        assertEquals(ConfirmationOutcome.LOCKED, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_LockedAccount_LeavesTotpStepUntouched() throws Exception {
        store.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(FIFTEEN_MINUTES));

        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(0, store.getTotpStepRequests());
    }

    @Test
    public void confirm_AccountLockedAfterRead_RefusesCode() throws Exception {
        TotpConfirmation racing = new TotpConfirmation(new LockingRaceCredentialStore(store,
                NOW.plus(FIFTEEN_MINUTES)), TestTotp.secondFactor(), clock);

        ConfirmationOutcome outcome = racing.confirm(Username.of(InMemoryCredentialStore.AUTHORIZER), currentCode());

        assertEquals(ConfirmationOutcome.CODE_ALREADY_USED, outcome);
    }

    @Test
    public void confirm_InactiveUser_ReturnsInactive() throws Exception {
        assertEquals(ConfirmationOutcome.INACTIVE, confirm(InMemoryCredentialStore.INACTIVE_USER, currentCode()));
    }

    @Test
    public void confirm_InactiveUser_LeavesTotpStepUntouched() throws Exception {
        confirm(InMemoryCredentialStore.INACTIVE_USER, currentCode());

        assertEquals(0, store.getTotpStepRequests());
    }

    @Test
    public void confirm_UnknownUser_ReturnsUnknownUser() throws Exception {
        assertEquals(ConfirmationOutcome.UNKNOWN_USER, confirm(UNKNOWN_USER, currentCode()));
    }

    @Test
    public void confirm_UserWithoutTotpSecret_ReturnsBadTotp() throws Exception {
        assertEquals(ConfirmationOutcome.BAD_TOTP, confirm(InMemoryCredentialStore.USER_WITHOUT_TOTP,
                currentCode()));
    }

    @Test
    public void confirm_CopiedTotpSecret_ReturnsUnreadableTotpSecret() throws Exception {
        assertEquals(ConfirmationOutcome.UNREADABLE_TOTP_SECRET,
                confirm(InMemoryCredentialStore.USER_WITH_COPIED_SECRET, currentCode()));
    }

    @Test
    public void confirm_CopiedTotpSecret_CountsFailure() throws Exception {
        confirm(InMemoryCredentialStore.USER_WITH_COPIED_SECRET, currentCode());

        assertEquals(1, failedAttemptsOf(InMemoryCredentialStore.USER_WITH_COPIED_SECRET));
    }

    @Test
    public void confirm_CurrentCodeAfterWrongCode_KeepsFailureCounter() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, laterCode());

        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(1, failedAttemptsOf(InMemoryCredentialStore.AUTHORIZER));
    }

    @Test
    public void confirm_UnavailableStore_ThrowsSqlException() {
        TotpConfirmation unavailable = new TotpConfirmation(new UnavailableCredentialStore(),
                TestTotp.secondFactor(), clock);

        assertThrows(SQLException.class, () -> unavailable.confirm(Username.of(InMemoryCredentialStore.AUTHORIZER),
                TotpCode.of(TestTotp.codeAt(NOW))));
    }

    private ConfirmationOutcome confirm(String username, TotpCode code) throws Exception {
        return confirmation.confirm(Username.of(username), code);
    }

    private TotpCode currentCode() throws Exception {
        return codeAt(clock.instant());
    }

    private TotpCode laterCode() throws Exception {
        return codeAt(clock.instant().plus(TEN_MINUTES));
    }

    private static TotpCode codeAt(Instant instant) throws Exception {
        return TotpCode.of(TestTotp.codeAt(instant));
    }

    private void failTimes(int times) throws Exception {
        for (int attempt = 0; attempt < times; attempt++) {
            confirm(InMemoryCredentialStore.AUTHORIZER, laterCode());
        }
    }

    private int failedAttemptsOf(String username) throws Exception {
        return store.findCredentials(Username.of(username)).map(UserCredentials::getFailedAttempts)
                .orElseThrow(IllegalStateException::new);
    }
}
