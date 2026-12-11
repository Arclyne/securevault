package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderIntegrityAuditorTest {

    private static final long FIRST_ID = 1L;
    private static final long SECOND_ID = 2L;
    private static final String TAMPERED_STATUS = "pendiente";
    private static final int FIRST = 0;
    private static final int SECOND = 1;
    private static final int ONE_VERDICT = 1;

    private InMemoryOrderAuditLookup lookup;
    private OrderIntegrityAuditor auditor;

    @BeforeEach
    public void createAuditor() {
        lookup = new InMemoryOrderAuditLookup();
        SignatureVerifier verifier = new SignatureVerifier();
        auditor = new OrderIntegrityAuditor(new RecordingConnections(), lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), verifier),
                new DecisionSignatureCheck(verifier));
    }

    @Test
    public void verifyAll_IntactPendingOrder_ReportsCorrect() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());

        assertTrue(auditor.verifyAll().get(FIRST).isCorrect());
    }

    @Test
    public void verifyAll_IntactPendingOrder_ReportsFolio() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());

        assertEquals(Optional.of(TestOrders.FOLIO), auditor.verifyAll().get(FIRST).getFolio());
    }

    @Test
    public void verifyAll_TamperedStatus_ReportsInvalidValue() throws Exception {
        lookup.addOrder(FIRST_ID, new AuditedOrder(
                StoredOrderBuilder.fixedVector().withStatusValue(TAMPERED_STATUS).build(), Optional.empty()));

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), auditor.verifyAll().get(FIRST).getTampering());
    }

    @Test
    public void verifyAll_ApprovedWithoutDecision_ReportsDecisionMissing() throws Exception {
        lookup.addOrder(FIRST_ID, new AuditedOrder(StoredOrderBuilder.fixedVector()
                .withStatus(OrderStatus.APPROVED).build(), Optional.empty()));

        assertEquals(Optional.of(OrderTampering.DECISION_MISSING), auditor.verifyAll().get(FIRST).getTampering());
    }

    @Test
    public void verifyAll_UnreadableRow_ReportsUnreadableRow() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());
        lookup.makeUnreadable(FIRST_ID);

        assertEquals(Optional.of(OrderTampering.UNREADABLE_ROW), auditor.verifyAll().get(FIRST).getTampering());
    }

    @Test
    public void verifyAll_UnreadableRow_KeepsCheckingTheNextOrder() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());
        lookup.addOrder(SECOND_ID, pendingOrder());
        lookup.makeUnreadable(FIRST_ID);

        assertTrue(auditor.verifyAll().get(SECOND).isCorrect());
    }

    @Test
    public void verifyAll_OrderGoneAfterListing_SkipsIt() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());
        lookup.addOrder(SECOND_ID, pendingOrder());
        lookup.removeAfterListing(FIRST_ID);
        List<OrderVerdict> verdicts = auditor.verifyAll();

        assertEquals(ONE_VERDICT, verdicts.size());
    }

    @Test
    public void verifyAll_NoOrders_ReportsNothing() throws Exception {
        assertEquals(Collections.emptyList(), auditor.verifyAll());
    }

    private static AuditedOrder pendingOrder() throws Exception {
        return new AuditedOrder(StoredOrderBuilder.fixedVector().build(), Optional.empty());
    }
}
