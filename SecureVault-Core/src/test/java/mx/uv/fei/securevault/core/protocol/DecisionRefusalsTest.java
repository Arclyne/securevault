package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.SignedDecision;
import mx.uv.fei.securevault.core.order.TestDecisions;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class DecisionRefusalsTest {

    private SessionClaims authorizer;
    private SignedDecision decision;

    @BeforeEach
    public void createDecision() throws Exception {
        authorizer = TestDecisions.authorizer();
        decision = TestDecisions.approval();
    }

    @Test
    public void rejectionFor_OrderNotFound_UsesInvalidInput() {
        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(OrderRefusal.ORDER_NOT_FOUND));
    }

    @Test
    public void rejectionFor_OrderNotPending_UsesInvalidInput() {
        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(OrderRefusal.ORDER_NOT_PENDING));
    }

    @Test
    public void rejectionFor_SelfDecision_UsesPermission() {
        assertEquals(ErrorCategory.PERMISSION, categoryOf(OrderRefusal.SELF_DECISION));
    }

    @Test
    public void rejectionFor_NotAuthorizer_UsesPermission() {
        assertEquals(ErrorCategory.PERMISSION, categoryOf(OrderRefusal.NOT_AUTHORIZER));
    }

    @Test
    public void rejectionFor_InvalidSignature_UsesIntegrity() {
        assertEquals(ErrorCategory.INTEGRITY, categoryOf(OrderRefusal.INVALID_SIGNATURE));
    }

    @Test
    public void rejectionFor_PublicKeyUnavailable_UsesInternal() {
        assertEquals(ErrorCategory.INTERNAL, categoryOf(OrderRefusal.PUBLIC_KEY_UNAVAILABLE));
    }

    @Test
    public void rejectionFor_SelfDecision_ReportsReason() {
        DecisionRejectedException rejection = (DecisionRejectedException) rejectionOf(
                new OrderRefusedException(OrderRefusal.SELF_DECISION));

        assertEquals(OrderRefusal.SELF_DECISION.name(), rejection.getRejection().getReason());
    }

    @Test
    public void rejectionFor_SessionRevoked_RejectsSession() {
        assertInstanceOf(SessionRejectedException.class,
                rejectionOf(new OrderRefusedException(OrderRefusal.SESSION_REVOKED)));
    }

    @Test
    public void rejectionFor_AccountChanged_NamesDecideOrder() {
        SessionRejectedException rejection = (SessionRejectedException) rejectionOf(
                new OrderRefusedException(OrderRefusal.ACCOUNT_CHANGED));

        assertEquals(Action.DECIDE_ORDER, rejection.getRejection().getAction());
    }

    @Test
    public void rejectionFor_TamperingFoundWhileWriting_ReportsTamperedOrder() {
        assertInstanceOf(TamperedOrderException.class, rejectionOf(tamperedWhileWriting()));
    }

    @Test
    public void rejectionFor_TamperingFoundWhileWriting_KeepsTamperingKind() {
        TamperedOrderException rejection = (TamperedOrderException) rejectionOf(tamperedWhileWriting());

        assertEquals(OrderTampering.DOCUMENT_HASH_MISMATCH, rejection.getReport().getTampering());
    }

    private ErrorCategory categoryOf(OrderRefusal refusal) {
        return rejectionOf(new OrderRefusedException(refusal)).getCategory();
    }

    private RequestRejectedException rejectionOf(OrderRefusedException refusal) {
        return DecisionRefusals.rejectionFor(refusal, authorizer, decision);
    }

    private static OrderRefusedException tamperedWhileWriting() {
        return new OrderRefusedException(OrderRefusal.ORDER_TAMPERED,
                new OrderTamperedException(TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
    }
}
