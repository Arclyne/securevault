package mx.uv.fei.securevault.core.session;


import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.user.AccountSummary;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;


public final class TestSessions {

    public static final long OPERATOR_ID = 1L;
    public static final AccountSummary OPERATOR = new AccountSummary(OPERATOR_ID,
            Username.of(InMemoryCredentialStore.ACTIVE_USER), Role.OPERATOR);
    public static final AccountSummary AUTHORIZER = new AccountSummary(InMemoryCredentialStore.AUTHORIZER_ID,
            Username.of(InMemoryCredentialStore.AUTHORIZER), Role.AUTHORIZER);
    public static final long AUDITOR_ID = 7L;
    public static final String AUDITOR_NAME = "auditor1";
    public static final AccountSummary AUDITOR = new AccountSummary(AUDITOR_ID, Username.of(AUDITOR_NAME),
            Role.AUDITOR);

    private TestSessions() {
    }

    public static TokenCodec codec(Clock clock) {
        return new TokenCodec(TestSecretKeys.tokenKey(), clock);
    }

    public static SessionClaims authorizerClaims(Instant issuedAt) {
        return new SessionClaims(InMemoryCredentialStore.AUTHORIZER_ID, AUTHORIZER.getUsername(), Role.AUTHORIZER,
                UUID.randomUUID().toString(), issuedAt, issuedAt.plus(TokenCodec.LIFETIME));
    }

    public static SessionClaims auditorClaims(Instant issuedAt) {
        return new SessionClaims(AUDITOR_ID, AUDITOR.getUsername(), Role.AUDITOR, UUID.randomUUID().toString(),
                issuedAt, issuedAt.plus(TokenCodec.LIFETIME));
    }

    public static SessionClaims operatorClaims(Instant issuedAt) {
        return new SessionClaims(OPERATOR_ID, OPERATOR.getUsername(), Role.OPERATOR, UUID.randomUUID().toString(),
                issuedAt, issuedAt.plus(TokenCodec.LIFETIME));
    }
}
