package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Role;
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
    private static final String AUTHORIZER = "autorizador1";

    private InMemoryOrderAuditLookup lookup;
    private RecordingConnections connections;
    private OrderIntegrityAuditor auditor;

    @BeforeEach
    public void createAuditor() {
        lookup = new InMemoryOrderAuditLookup();
        SignatureVerifier verifier = new SignatureVerifier();
        connections = new RecordingConnections();
        auditor = new OrderIntegrityAuditor(connections, lookup,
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
    public void verifyAll_OrderGoneAfterListing_ReportsVanished() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());
        lookup.removeAfterListing(FIRST_ID);

        List<OrderVerdict> verdicts = auditor.verifyAll();

        assertEquals(Optional.of(OrderTampering.ORDER_VANISHED), verdicts.get(FIRST).getTampering());
    }

    @Test
    public void verifyAll_ConnectionLost_ThrowsSqlException() throws Exception {
        lookup.addOrder(FIRST_ID, pendingOrder());
        lookup.makeUnreadable(FIRST_ID);
        connections.dropConnections();

        assertThrows(SQLException.class, () -> auditor.verifyAll());
    }

    @Test
    public void verifyAll_DecidedOrderSignedByAuthorizer_ReportsCorrect() throws Exception {
        lookup.addOrder(FIRST_ID, approvedOrder(TestDeciders.signatureOf(Decision.APPROVE, TestDecisions.DECIDED_AT)));

        List<OrderVerdict> verdicts = auditor.verifyAll();

        assertTrue(verdicts.get(FIRST).isCorrect());
    }

    @Test
    public void verifyAll_DecidedOrderWithOppositeSignature_ReportsInvalidAuthorizerSignature() throws Exception {
        lookup.addOrder(FIRST_ID, approvedOrder(TestDeciders.signatureOf(Decision.REJECT, TestDecisions.DECIDED_AT)));

        List<OrderVerdict> verdicts = auditor.verifyAll();

        assertEquals(Optional.of(OrderTampering.AUTHORIZER_SIGNATURE_INVALID), verdicts.get(FIRST).getTampering());
    }

    @Test
    public void verifyAll_NoOrders_ReportsNothing() throws Exception {
        assertEquals(Collections.emptyList(), auditor.verifyAll());
    }

    private static AuditedOrder pendingOrder() throws Exception {
        return new AuditedOrder(StoredOrderBuilder.fixedVector().build(), Optional.empty());
    }

    private static AuditedOrder approvedOrder(byte[] signature) throws Exception {
        StoredAuthorizer authorizer = new StoredAuthorizer(Optional.of(AUTHORIZER),
                Optional.of(Role.AUTHORIZER.getDatabaseValue()),
                Optional.of(TestDecisions.authorizerKeys().getPublic().getEncoded()));
        StoredDecision decision = new StoredDecision(authorizer, Optional.of(signature),
                Optional.of(OrderTimestamp.of(TestDecisions.DECIDED_AT).getInstant()));

        return new AuditedOrder(StoredOrderBuilder.fixedVector().withStatus(OrderStatus.APPROVED).build(),
                Optional.of(decision));
    }
}
