package mx.uv.fei.securevault.core.order;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;


public final class TestDecisions {

    public static final String DECIDED_AT = "2026-12-11T17:05:00.123Z";
    static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final boolean ACTIVE = true;
    private static final boolean NOT_REVOKED = false;

    private TestDecisions() {
    }

    public static SessionClaims authorizer() {
        return TestSessions.authorizerClaims(ISSUED_AT);
    }

    public static SessionClaims requesterActingAsAuthorizer() {
        return new SessionClaims(InMemoryCredentialStore.AUTHORIZER_ID, TestSessions.OPERATOR.getUsername(),
                Role.AUTHORIZER, UUID.randomUUID().toString(), ISSUED_AT, ISSUED_AT.plus(TokenCodec.LIFETIME));
    }

    static KeyPair authorizerKeys() throws GeneralSecurityException {
        return TestRsaKeys.other();
    }

    static Optional<SignerAccount> accountOf(SessionClaims session) throws GeneralSecurityException {
        return Optional.of(new SignerAccount(session.getUsername().getValue(), session.getRole(), ACTIVE,
                NOT_REVOKED, Optional.of(authorizerKeys().getPublic().getEncoded())));
    }

    static DecisionTerms terms(Decision decision) {
        return new DecisionTerms(decision, OrderTimestamp.of(DECIDED_AT));
    }

    public static SignedDecision approval() throws GeneralSecurityException, IOException {
        return signed(TestOrders.opened(), Decision.APPROVE);
    }

    static SignedDecision signed(OpenedOrder order, Decision decision) throws GeneralSecurityException {
        return signedFor(order, terms(decision), terms(decision));
    }

    static SignedDecision signedFor(OpenedOrder signedOrder, DecisionTerms signedTerms, DecisionTerms sentTerms)
            throws GeneralSecurityException {
        byte[] signature = TestRsaKeys.sign(authorizerKeys().getPrivate(),
                SignedDecisionContent.of(signedOrder, signedTerms));

        return new SignedDecision(Folio.of(TestOrders.FOLIO), sentTerms, OrderSignature.of(signature));
    }
}
