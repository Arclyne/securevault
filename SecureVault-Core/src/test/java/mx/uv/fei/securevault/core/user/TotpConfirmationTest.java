package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.time.Instant;

import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.MutableClock;
import mx.uv.fei.securevault.core.security.TestTotp;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class TotpConfirmationTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);
    private static final Duration FIFTEEN_MINUTES = Duration.ofMinutes(15);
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
    public void confirm_CurrentCode_ReturnsSuccess() throws Exception {
        assertEquals(LoginOutcome.SUCCESS, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_WrongCode_ReturnsBadTotp() throws Exception {
        assertEquals(LoginOutcome.BAD_TOTP, confirm(InMemoryCredentialStore.AUTHORIZER, laterCode()));
    }

    @Test
    public void confirm_WrongCode_CountsFailure() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, laterCode());

        assertEquals(1, failedAttemptsOf(InMemoryCredentialStore.AUTHORIZER));
    }

    @Test
    public void confirm_ReusedCode_ReturnsBadTotp() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(LoginOutcome.BAD_TOTP, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_FifthWrongCode_ReturnsAccountLocked() throws Exception {
        for (int attempt = 1; attempt < LockoutPolicy.LOCK_THRESHOLD; attempt++) {
            confirm(InMemoryCredentialStore.AUTHORIZER, laterCode());
        }

        assertEquals(LoginOutcome.ACCOUNT_LOCKED, confirm(InMemoryCredentialStore.AUTHORIZER, laterCode()));
    }

    @Test
    public void confirm_LockedAccount_ReturnsLocked() throws Exception {
        store.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(FIFTEEN_MINUTES));

        assertEquals(LoginOutcome.LOCKED, confirm(InMemoryCredentialStore.AUTHORIZER, currentCode()));
    }

    @Test
    public void confirm_LockedAccount_LeavesTotpStepUntouched() throws Exception {
        store.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(FIFTEEN_MINUTES));

        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(0, store.getTotpStepRequests());
    }

    @Test
    public void confirm_InactiveUser_ReturnsInactive() throws Exception {
        assertEquals(LoginOutcome.INACTIVE, confirm(InMemoryCredentialStore.INACTIVE_USER, currentCode()));
    }

    @Test
    public void confirm_UnknownUser_ReturnsUnknownUser() throws Exception {
        assertEquals(LoginOutcome.UNKNOWN_USER, confirm(UNKNOWN_USER, currentCode()));
    }

    @Test
    public void confirm_UserWithoutTotpSecret_ReturnsBadTotp() throws Exception {
        assertEquals(LoginOutcome.BAD_TOTP, confirm(InMemoryCredentialStore.USER_WITHOUT_TOTP, currentCode()));
    }

    @Test
    public void confirm_CopiedTotpSecret_ReturnsUnreadableTotpSecret() throws Exception {
        assertEquals(LoginOutcome.UNREADABLE_TOTP_SECRET,
                confirm(InMemoryCredentialStore.USER_WITH_COPIED_SECRET, currentCode()));
    }

    @Test
    public void confirm_CurrentCode_KeepsFailureCounter() throws Exception {
        confirm(InMemoryCredentialStore.AUTHORIZER, laterCode());

        confirm(InMemoryCredentialStore.AUTHORIZER, currentCode());

        assertEquals(1, failedAttemptsOf(InMemoryCredentialStore.AUTHORIZER));
    }

    private LoginOutcome confirm(String username, TotpCode code) throws Exception {
        return confirmation.confirm(Username.of(username), code);
    }

    private TotpCode currentCode() throws Exception {
        return TotpCode.of(TestTotp.codeAt(clock.instant()));
    }

    private TotpCode laterCode() throws Exception {
        return TotpCode.of(TestTotp.codeAt(clock.instant().plus(TEN_MINUTES)));
    }

    private int failedAttemptsOf(String username) throws Exception {
        return store.findCredentials(Username.of(username)).map(UserCredentials::getFailedAttempts)
                .orElseThrow(IllegalStateException::new);
    }
}
