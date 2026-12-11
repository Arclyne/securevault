package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderDeciderTest {

    private static final int ONE_CONNECTION = 1;

    private final SessionClaims authorizer = TestDecisions.authorizer();
    private RecordingConnections connections;
    private OrderDecider decider;
    private SignedDecision approval;

    @BeforeEach
    public void createDecider() throws Exception {
        InMemoryOrderLookup lookup = new InMemoryOrderLookup();
        lookup.addOrder(StoredOrderBuilder.fixedVector().build());
        InMemoryOrderStore store = new InMemoryOrderStore(TestDecisions.accountOf(authorizer));
        connections = new RecordingConnections();
        decider = new OrderDecider(connections, store, new DecisionInspection(store, lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier()),
                new SignatureVerifier()));
        approval = TestDecisions.signed(TestOrders.opened(), Decision.APPROVE);
    }

    @Test
    public void review_ValidApproval_ReturnsOrder() throws Exception {
        assertEquals(TestOrders.FOLIO, decider.review(approval, authorizer).getOrder().getFolio().getValue());
    }

    @Test
    public void review_ValidApproval_ClosesItsConnection() throws Exception {
        decider.review(approval, authorizer);

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void prepare_ValidApproval_KeepsDecision() {
        assertEquals(Decision.APPROVE, decider.prepare(approval, authorizer).getDecision());
    }
}
