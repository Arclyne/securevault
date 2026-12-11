package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.domain.Username;
import org.junit.jupiter.api.Test;


public class SignedDecisionContentTest {

    private static final String ORDER_TEXT =
            "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|José Pérez|Pago de factura 12\nmarzo";
    private static final String PDF_HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final String PNG_HASH = "65a7fff4b8a29049ce83214f49bbe322c28957206bfd5adc139b0a46c59d5668";
    private static final String SEPARATOR = "|";
    private static final String REQUESTER = "operador1";
    private static final String OTHER_REQUESTER = "operador2";
    private static final String APPROVED_VALUE = "APROBADA";
    private static final String REJECTED_VALUE = "RECHAZADA";
    private static final String DECIDED_AT = "2026-12-11T17:05:00.000Z";
    private static final String LATER_DECIDED_AT = "2026-12-11T17:05:00.001Z";
    private static final byte[] NO_KEY = new byte[0];

    @Test
    public void of_ApprovedOrder_MatchesAgreedFormat() {
        byte[] expected = (REQUESTER + SEPARATOR + ORDER_TEXT + SEPARATOR + PDF_HASH + SEPARATOR + APPROVED_VALUE
                + SEPARATOR + DECIDED_AT).getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(expected, SignedDecisionContent.of(opened(REQUESTER, TestOrders.withDocuments(
                TestDocuments.pdf())), terms(Decision.APPROVE, DECIDED_AT)));
    }

    @Test
    public void of_RejectedOrderWithTwoDocuments_PutsDecisionAfterLastHash() {
        byte[] expected = (REQUESTER + SEPARATOR + ORDER_TEXT + SEPARATOR + PDF_HASH + SEPARATOR + PNG_HASH
                + SEPARATOR + REJECTED_VALUE + SEPARATOR + DECIDED_AT).getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(expected, SignedDecisionContent.of(opened(REQUESTER, TestOrders.withDocuments(
                TestDocuments.pdf(), TestDocuments.png())), terms(Decision.REJECT, DECIDED_AT)));
    }

    @Test
    public void of_OppositeDecisions_DifferInContent() {
        OpenedOrder order = opened(REQUESTER, TestOrders.withDocuments(TestDocuments.pdf()));

        assertFalse(Arrays.equals(SignedDecisionContent.of(order, terms(Decision.APPROVE, DECIDED_AT)),
                SignedDecisionContent.of(order, terms(Decision.REJECT, DECIDED_AT))));
    }

    @Test
    public void of_OtherRequester_DiffersInContent() {
        NewOrder order = TestOrders.withDocuments(TestDocuments.pdf());

        assertFalse(Arrays.equals(SignedDecisionContent.of(opened(REQUESTER, order), terms(Decision.APPROVE,
                DECIDED_AT)), SignedDecisionContent.of(opened(OTHER_REQUESTER, order), terms(Decision.APPROVE,
                DECIDED_AT))));
    }

    @Test
    public void of_OtherDecisionTime_DiffersInContent() {
        OpenedOrder order = opened(REQUESTER, TestOrders.withDocuments(TestDocuments.pdf()));

        assertFalse(Arrays.equals(SignedDecisionContent.of(order, terms(Decision.APPROVE, DECIDED_AT)),
                SignedDecisionContent.of(order, terms(Decision.APPROVE, LATER_DECIDED_AT))));
    }

    @Test
    public void of_NullOrder_Throws() {
        DecisionTerms terms = terms(Decision.APPROVE, DECIDED_AT);

        assertThrows(IllegalArgumentException.class, () -> SignedDecisionContent.of(null, terms));
    }

    @Test
    public void of_NullTerms_Throws() {
        OpenedOrder order = opened(REQUESTER, TestOrders.withDocuments(TestDocuments.pdf()));

        assertThrows(IllegalArgumentException.class, () -> SignedDecisionContent.of(order, null));
    }

    private static OpenedOrder opened(String requester, NewOrder order) {
        return new OpenedOrder(order, Username.of(requester), OrderStatus.PENDING, TestOrders.fixedSignature(),
                NO_KEY);
    }

    private static DecisionTerms terms(Decision decision, String decidedAt) {
        return new DecisionTerms(decision, OrderTimestamp.of(decidedAt));
    }
}
