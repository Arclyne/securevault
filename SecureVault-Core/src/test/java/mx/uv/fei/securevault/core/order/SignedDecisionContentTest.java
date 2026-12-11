package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import org.junit.jupiter.api.Test;


public class SignedDecisionContentTest {

    private static final String ORDER_TEXT =
            "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|José Pérez|Pago de factura 12\nmarzo";
    private static final String PDF_HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final String PNG_HASH = "65a7fff4b8a29049ce83214f49bbe322c28957206bfd5adc139b0a46c59d5668";
    private static final String SEPARATOR = "|";
    private static final String APPROVED_VALUE = "APROBADA";
    private static final String REJECTED_VALUE = "RECHAZADA";

    @Test
    public void of_ApprovedOrder_AppendsDecisionToOrderText() {
        byte[] expected = (ORDER_TEXT + SEPARATOR + PDF_HASH + SEPARATOR + APPROVED_VALUE)
                .getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(expected, SignedDecisionContent.of(TestOrders.withDocuments(TestDocuments.pdf()),
                Decision.APPROVE));
    }

    @Test
    public void of_RejectedOrderWithTwoDocuments_AppendsDecisionAfterLastHash() {
        byte[] expected = (ORDER_TEXT + SEPARATOR + PDF_HASH + SEPARATOR + PNG_HASH + SEPARATOR + REJECTED_VALUE)
                .getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(expected, SignedDecisionContent.of(
                TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png()), Decision.REJECT));
    }

    @Test
    public void of_OppositeDecisions_DifferInContent() {
        NewOrder order = TestOrders.withDocuments(TestDocuments.pdf());

        assertFalse(Arrays.equals(SignedDecisionContent.of(order, Decision.APPROVE),
                SignedDecisionContent.of(order, Decision.REJECT)));
    }

    @Test
    public void of_ApprovedOrder_DiffersFromRequesterContent() {
        NewOrder order = TestOrders.withDocuments(TestDocuments.pdf());

        assertFalse(Arrays.equals(SignedOrderContent.of(order), SignedDecisionContent.of(order, Decision.APPROVE)));
    }
}
