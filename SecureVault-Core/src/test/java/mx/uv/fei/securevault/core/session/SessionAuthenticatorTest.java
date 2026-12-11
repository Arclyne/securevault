package mx.uv.fei.securevault.core.session;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.MutableClock;
import mx.uv.fei.securevault.core.user.AccountSummary;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class SessionAuthenticatorTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final Duration FIFTEEN_MINUTES = Duration.ofMinutes(15);
    private static final long INACTIVE_USER_ID = 2L;
    private static final long OTHER_USER_ID = 99L;
    private static final String UNKNOWN_USER = "nadie.registrado";

    private InMemoryCredentialStore store;
    private InMemoryRevocationStore revocations;
    private TokenCodec codec;
    private SessionAuthenticator authenticator;

    @BeforeEach
    public void createAuthenticator() throws Exception {
        store = new InMemoryCredentialStore();
        revocations = new InMemoryRevocationStore();
        codec = TestSessions.codec(new MutableClock(NOW));
        authenticator = new SessionAuthenticator(codec, revocations, store);
    }

    @Test
    public void authenticate_FreshToken_ReturnsSameTokenId() throws Exception {
        IssuedToken token = codec.issue(TestSessions.OPERATOR);

        assertEquals(token.getClaims().getTokenId(), authenticator.authenticate(token.getToken()).getTokenId());
    }

    @Test
    public void authenticate_RevokedToken_ThrowsRevoked() throws Exception {
        IssuedToken token = codec.issue(TestSessions.OPERATOR);
        revocations.revoke(token.getClaims());

        assertEquals(SessionProblem.REVOKED, failureOf(token.getToken()).getProblem());
    }

    @Test
    public void authenticate_RevokedToken_ReportsTokenId() throws Exception {
        IssuedToken token = codec.issue(TestSessions.OPERATOR);
        revocations.revoke(token.getClaims());

        assertEquals(Optional.of(token.getClaims().getTokenId()), failureOf(token.getToken()).getKnownTokenId());
    }

    @Test
    public void authenticate_InactiveUser_ThrowsAccountChanged() throws Exception {
        AccountSummary inactive = new AccountSummary(INACTIVE_USER_ID,
                Username.of(InMemoryCredentialStore.INACTIVE_USER), Role.OPERATOR);

        assertEquals(SessionProblem.ACCOUNT_CHANGED, problemFor(inactive));
    }

    @Test
    public void authenticate_RoleNoLongerHeld_ThrowsAccountChanged() throws Exception {
        AccountSummary promoted = new AccountSummary(TestSessions.OPERATOR_ID,
                TestSessions.OPERATOR.getUsername(), Role.AUDITOR);

        assertEquals(SessionProblem.ACCOUNT_CHANGED, problemFor(promoted));
    }

    @Test
    public void authenticate_OtherUserId_ThrowsAccountChanged() throws Exception {
        AccountSummary otherId = new AccountSummary(OTHER_USER_ID, TestSessions.OPERATOR.getUsername(),
                Role.OPERATOR);

        assertEquals(SessionProblem.ACCOUNT_CHANGED, problemFor(otherId));
    }

    @Test
    public void authenticate_UnknownUser_ThrowsAccountChanged() throws Exception {
        AccountSummary unknown = new AccountSummary(TestSessions.OPERATOR_ID, Username.of(UNKNOWN_USER),
                Role.OPERATOR);

        assertEquals(SessionProblem.ACCOUNT_CHANGED, problemFor(unknown));
    }

    @Test
    public void authenticate_LockedAccount_KeepsSession() throws Exception {
        IssuedToken token = codec.issue(TestSessions.OPERATOR);
        store.lockUntil(InMemoryCredentialStore.ACTIVE_USER, NOW.plus(FIFTEEN_MINUTES));

        assertEquals(token.getClaims().getTokenId(), authenticator.authenticate(token.getToken()).getTokenId());
    }

    private SessionProblem problemFor(AccountSummary account) throws Exception {
        return failureOf(codec.issue(account).getToken()).getProblem();
    }

    private SessionFailure failureOf(SessionToken token) {
        InvalidSessionException rejection = assertThrows(InvalidSessionException.class,
                () -> authenticator.authenticate(token));

        return rejection.getFailure();
    }
}
