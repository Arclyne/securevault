package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.SignedDecision;
import mx.uv.fei.securevault.core.order.TestDecisions;
import mx.uv.fei.securevault.core.security.TestTotp;
import mx.uv.fei.securevault.core.session.InMemoryRevocationStore;
import mx.uv.fei.securevault.core.session.RevocationStore;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.session.UnavailableRevocationStore;
import mx.uv.fei.securevault.core.user.ConfirmationOutcome;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import mx.uv.fei.securevault.core.user.LockoutPolicy;
import mx.uv.fei.securevault.core.user.TotpConfirmation;
import mx.uv.fei.securevault.core.user.UnavailableCredentialStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class DecisionConfirmationStepTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:05:00Z");
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);
    private static final String UNKNOWN_USER = "nadie";
    private static final long UNKNOWN_USER_ID = 99L;

    private InMemoryCredentialStore credentials;
    private InMemoryRevocationStore revocations;
    private MutableClock clock;
    private SessionClaims authorizer;
    private SignedDecision decision;

    @BeforeEach
    public void createStep() throws Exception {
        credentials = new InMemoryCredentialStore();
        revocations = new InMemoryRevocationStore();
        clock = new MutableClock(NOW);
        authorizer = TestDecisions.authorizer();
        decision = TestDecisions.approval();
    }

    @Test
    public void confirm_CurrentCode_KeepsSession() throws Exception {
        step(revocations).confirm(authorizer, decision, currentCode());

        assertFalse(revocations.isRevoked(authorizer.getTokenId()));
    }

    @Test
    public void confirm_WrongCode_RejectsAsAuthentication() throws Exception {
        assertEquals(ErrorCategory.AUTHENTICATION, rejectionFor(authorizer, laterCode()).getCategory());
    }

    @Test
    public void confirm_WrongCode_KeepsSession() throws Exception {
        attempt(authorizer, laterCode());

        assertFalse(revocations.isRevoked(authorizer.getTokenId()));
    }

    @Test
    public void confirm_ReusedCode_RejectsCodeAlreadyUsed() throws Exception {
        TotpCode code = currentCode();
        step(revocations).confirm(authorizer, decision, code);

        assertEquals(ConfirmationOutcome.CODE_ALREADY_USED.name(), reasonFor(authorizer, code));
    }

    @Test
    public void confirm_ReusedCode_KeepsSession() throws Exception {
        TotpCode code = currentCode();
        step(revocations).confirm(authorizer, decision, code);
        attempt(authorizer, code);

        assertFalse(revocations.isRevoked(authorizer.getTokenId()));
    }

    @Test
    public void confirm_LastAllowedWrongCode_RejectsAccountLocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        assertEquals(ConfirmationOutcome.ACCOUNT_LOCKED.name(), reasonFor(authorizer, laterCode()));
    }

    @Test
    public void confirm_LastAllowedWrongCode_RevokesSession() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertTrue(revocations.isRevoked(authorizer.getTokenId()));
    }

    @Test
    public void confirm_LockedAccount_RevokesSession() throws Exception {
        credentials.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(TEN_MINUTES));
        attempt(authorizer, currentCode());

        assertTrue(revocations.isRevoked(authorizer.getTokenId()));
    }

    @Test
    public void confirm_InactiveUser_RevokesSession() throws Exception {
        SessionClaims inactive = sessionOf(InMemoryCredentialStore.INACTIVE_USER);
        attempt(inactive, currentCode());

        assertTrue(revocations.isRevoked(inactive.getTokenId()));
    }

    @Test
    public void confirm_UnknownUser_RevokesSession() throws Exception {
        SessionClaims unknown = sessionOf(UNKNOWN_USER);
        attempt(unknown, currentCode());

        assertTrue(revocations.isRevoked(unknown.getTokenId()));
    }

    @Test
    public void confirm_RevocationFails_KeepsAuthenticationCategory() throws Exception {
        credentials.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(TEN_MINUTES));
        DecisionConfirmationStep failing = step(new UnavailableRevocationStore());
        TotpCode code = currentCode();

        assertEquals(ErrorCategory.AUTHENTICATION, rejectionWith(failing, authorizer, code).getCategory());
    }

    @Test
    public void confirm_RevocationFails_ReportsSessionNotRevoked() throws Exception {
        credentials.lockUntil(InMemoryCredentialStore.AUTHORIZER, NOW.plus(TEN_MINUTES));
        DecisionConfirmationStep failing = step(new UnavailableRevocationStore());
        TotpCode code = currentCode();

        assertEquals(ConfirmationOutcome.LOCKED.name() + DecisionConfirmationStep.SESSION_NOT_REVOKED_SUFFIX,
                rejectionWith(failing, authorizer, code).getRejection().getReason());
    }

    @Test
    public void confirm_UnavailableCredentialStore_RejectsAsInternal() throws Exception {
        DecisionConfirmationStep unavailable = new DecisionConfirmationStep(new TotpConfirmation(
                new UnavailableCredentialStore(), TestTotp.secondFactor(), clock), revocations);
        TotpCode code = currentCode();

        assertEquals(DecisionConfirmationStep.CONFIRMATION_FAILED_REASON,
                rejectionWith(unavailable, authorizer, code).getRejection().getReason());
    }

    private DecisionConfirmationStep step(RevocationStore store) {
        return new DecisionConfirmationStep(new TotpConfirmation(credentials, TestTotp.secondFactor(), clock),
                store);
    }

    private DecisionRejectedException rejectionFor(SessionClaims session, TotpCode code) {
        return rejectionWith(step(revocations), session, code);
    }

    private DecisionRejectedException rejectionWith(DecisionConfirmationStep built, SessionClaims session,
                                                    TotpCode code) {
        return assertThrows(DecisionRejectedException.class, () -> built.confirm(session, decision, code));
    }

    private String reasonFor(SessionClaims session, TotpCode code) {
        return rejectionFor(session, code).getRejection().getReason();
    }

    private void attempt(SessionClaims session, TotpCode code) {
        rejectionFor(session, code);
    }

    private void failTimes(int times) throws Exception {
        for (int failure = 0; failure < times; failure++) {
            attempt(authorizer, laterCode());
        }
    }

    private SessionClaims sessionOf(String username) {
        return new SessionClaims(UNKNOWN_USER_ID, Username.of(username), Role.AUTHORIZER,
                UUID.randomUUID().toString(), NOW, NOW.plus(TokenCodec.LIFETIME));
    }

    private TotpCode currentCode() throws Exception {
        return TotpCode.of(TestTotp.codeAt(clock.instant()));
    }

    private TotpCode laterCode() throws Exception {
        return TotpCode.of(TestTotp.codeAt(clock.instant().plus(TEN_MINUTES)));
    }
}
