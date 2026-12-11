package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderDeciderTest {

    private static final int ONE_CONNECTION = 1;
    private static final String TAMPERED_STATUS = "pendiente";

    private final SessionClaims authorizer = TestDecisions.authorizer();
    private RecordingConnections connections;
    private OrderDecider decider;
    private SignedDecision approval;

    @BeforeEach
    public void createDecider() throws Exception {
        InMemoryOrderLookup lookup = new InMemoryOrderLookup();
        lookup.addOrder(StoredOrderBuilder.fixedVector().build());
        connections = new RecordingConnections();
        decider = deciderWith(lookup);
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
    public void review_UnknownFolio_ClosesItsConnection() throws Exception {
        decider = deciderWith(new InMemoryOrderLookup());

        attempt(approval);

        assertEquals(ONE_CONNECTION, connections.getClosed());
    }

    @Test
    public void review_TamperedOrder_ThrowsTampering() throws Exception {
        InMemoryOrderLookup tampered = new InMemoryOrderLookup();
        tampered.addOrder(StoredOrderBuilder.fixedVector().withStatusValue(TAMPERED_STATUS).build());
        decider = deciderWith(tampered);

        assertThrows(OrderTamperedException.class, () -> decider.review(approval, authorizer));
    }

    @Test
    public void prepare_ValidApproval_KeepsDecision() {
        assertEquals(Decision.APPROVE, decider.prepare(approval, authorizer).getDecision());
    }

    private OrderDecider deciderWith(InMemoryOrderLookup lookup) throws Exception {
        InMemoryOrderStore store = new InMemoryOrderStore(TestDecisions.accountOf(authorizer));

        return new OrderDecider(connections, store, new DecisionInspection(store, lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier()),
                new SignatureVerifier()));
    }

    private Optional<OrderRefusal> attempt(SignedDecision decision) throws Exception {
        Optional<OrderRefusal> refusal = Optional.empty();
        try {
            decider.review(decision, authorizer);
        } catch (OrderRefusedException e) {
            refusal = Optional.of(e.getRefusal());
        }

        return refusal;
    }
}
