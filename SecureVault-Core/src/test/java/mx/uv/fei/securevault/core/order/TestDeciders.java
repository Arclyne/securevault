package mx.uv.fei.securevault.core.order;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class TestDeciders {

    private final InMemoryOrderLookup lookup = new InMemoryOrderLookup();
    private final InMemoryOrderStore store;
    private final OrderDecider decider;

    private TestDeciders(Optional<SignerAccount> account) {
        store = new InMemoryOrderStore(account);
        decider = new OrderDecider(new RecordingConnections(), store, new DecisionInspection(store, lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier()),
                new SignatureVerifier()));
    }

    public static TestDeciders forAuthorizer(SessionClaims authorizer) throws Exception {
        TestDeciders deciders = new TestDeciders(TestDecisions.accountOf(authorizer));
        deciders.lookup.addOrder(StoredOrderBuilder.fixedVector().build());

        return deciders;
    }

    public static TestDeciders withoutAccount() throws Exception {
        TestDeciders deciders = new TestDeciders(Optional.empty());
        deciders.lookup.addOrder(StoredOrderBuilder.fixedVector().build());

        return deciders;
    }

    public static byte[] signatureOf(Decision decision, String decidedAt) throws GeneralSecurityException,
            IOException {
        DecisionTerms terms = new DecisionTerms(decision, OrderTimestamp.of(decidedAt));

        return TestRsaKeys.sign(TestDecisions.authorizerKeys().getPrivate(),
                SignedDecisionContent.of(TestOrders.opened(), terms));
    }

    public OrderDecider getDecider() {
        return decider;
    }

    public void replaceWithStatus(OrderStatus status) throws Exception {
        lookup.addOrder(StoredOrderBuilder.fixedVector().withStatus(status).build());
    }

    public void tamperStatus(String value) throws Exception {
        lookup.addOrder(StoredOrderBuilder.fixedVector().withStatusValue(value).build());
    }

    public void removeOrders() {
        lookup.removeAll();
    }

    public void breakDatabase() {
        lookup.breakDatabase();
    }

    public void refuseDecisions() {
        store.refuseDecisions();
    }

    public List<SignedDecision> getRecordedDecisions() {
        return store.getDecisions();
    }
}
