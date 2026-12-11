package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.util.Collections;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class DecisionRecordingTest {

    private static final Connection NO_CONNECTION = null;
    private static final String TAMPERED_STATUS = "pendiente";

    private final SessionClaims authorizer = TestDecisions.authorizer();
    private InMemoryOrderLookup lookup;
    private InMemoryOrderStore store;
    private OpenedOrder opened;

    @BeforeEach
    public void storeFixedVector() throws Exception {
        lookup = new InMemoryOrderLookup();
        lookup.addOrder(StoredOrderBuilder.fixedVector().build());
        store = new InMemoryOrderStore(TestDecisions.accountOf(authorizer));
        opened = TestOrders.opened();
    }

    @Test
    public void writeTo_ValidApproval_RecordsDecision() throws Exception {
        SignedDecision decision = TestDecisions.signed(opened, Decision.APPROVE);

        recording(decision).writeTo(NO_CONNECTION);

        assertEquals(Collections.singletonList(decision), store.getDecisions());
    }

    @Test
    public void writeTo_ValidApproval_UsesSessionUserId() throws Exception {
        recording(TestDecisions.signed(opened, Decision.APPROVE)).writeTo(NO_CONNECTION);

        assertEquals(Collections.singletonList(authorizer.getUserId()), store.getAuthorizerIds());
    }

    @Test
    public void writeTo_DecisionNotStored_RefusesNotPending() throws Exception {
        store.refuseDecisions();

        assertEquals(Optional.of(OrderRefusal.ORDER_NOT_PENDING),
                refusalOf(TestDecisions.signed(opened, Decision.APPROVE)));
    }

    @Test
    public void writeTo_TamperedOrder_RefusesTamperedOrder() throws Exception {
        lookup.addOrder(StoredOrderBuilder.fixedVector().withStatusValue(TAMPERED_STATUS).build());

        assertEquals(Optional.of(OrderRefusal.ORDER_TAMPERED),
                refusalOf(TestDecisions.signed(opened, Decision.APPROVE)));
    }

    @Test
    public void writeTo_AlreadyDecided_RecordsNothing() throws Exception {
        lookup.addOrder(StoredOrderBuilder.fixedVector().withStatus(OrderStatus.REJECTED).build());

        refusalOf(TestDecisions.signed(opened, Decision.APPROVE));

        assertEquals(Collections.emptyList(), store.getDecisions());
    }

    @Test
    public void writeTo_OppositeDecisionSigned_RecordsNothing() throws Exception {
        refusalOf(TestDecisions.signedFor(opened, TestDecisions.terms(Decision.REJECT),
                TestDecisions.terms(Decision.APPROVE)));

        assertEquals(Collections.emptyList(), store.getDecisions());
    }

    @Test
    public void getDecidedAt_AnyDecision_ReturnsSignedTime() throws Exception {
        assertEquals(TestDecisions.DECIDED_AT, recording(TestDecisions.signed(opened, Decision.REJECT))
                .getDecidedAt().getValue());
    }

    @Test
    public void getDecision_Rejection_ReturnsReject() throws Exception {
        assertEquals(Decision.REJECT, recording(TestDecisions.signed(opened, Decision.REJECT)).getDecision());
    }

    @Test
    public void getFolio_AnyDecision_ReturnsDecidedFolio() throws Exception {
        assertEquals(TestOrders.FOLIO, recording(TestDecisions.signed(opened, Decision.REJECT)).getFolio()
                .getValue());
    }

    private DecisionRecording recording(SignedDecision decision) {
        DecisionInspection inspection = new DecisionInspection(store, lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier()),
                new SignatureVerifier());

        return new DecisionRecording(authorizer, decision, inspection, store);
    }

    private Optional<OrderRefusal> refusalOf(SignedDecision decision) throws Exception {
        Optional<OrderRefusal> refusal = Optional.empty();
        try {
            recording(decision).writeTo(NO_CONNECTION);
        } catch (OrderRefusedException e) {
            refusal = Optional.of(e.getRefusal());
        }

        return refusal;
    }
}
