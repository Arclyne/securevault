package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;

import org.junit.jupiter.api.Test;


class OrderDetailTest {

    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String FIRST_HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final String SECOND_HASH = "65a7fff4b8a29049ce83214f49bbe322c28957206bfd5adc139b0a46c59d5668";
    private static final byte[] NO_BYTES = new byte[0];

    @Test
    void toSignedOrderText_OneDocument_MatchesCoreExample() {
        OrderDetail order = orderWith("PENDIENTE", document(FIRST_HASH));

        assertEquals(FOLIO + "|1500.00|José Pérez|Pago de factura 12\nmarzo|" + FIRST_HASH,
                order.toSignedOrderText());
    }

    @Test
    void toSignedOrderText_TwoDocuments_AddsHashesInOrder() {
        OrderDetail order = orderWith("PENDIENTE", document(FIRST_HASH), document(SECOND_HASH));

        assertEquals(FOLIO + "|1500.00|José Pérez|Pago de factura 12\nmarzo|" + FIRST_HASH + "|"
                + SECOND_HASH, order.toSignedOrderText());
    }

    @Test
    void toSignedDecisionText_RejectionWithTwoDocuments_AddsRequesterDecisionAndTime() {
        OrderDetail order = orderWith("PENDIENTE", document(FIRST_HASH), document(SECOND_HASH));

        assertEquals("operador1|" + FOLIO + "|1500.00|Jos\u00e9 P\u00e9rez|Pago de factura 12\nmarzo|" + FIRST_HASH
                + "|" + SECOND_HASH + "|RECHAZADA|2026-12-11T17:05:00.123Z",
                order.toSignedDecisionText(Decision.REJECT, "2026-12-11T17:05:00.123Z"));
    }

    @Test
    void isPending_PendingStatus_ReturnsTrue() {
        assertTrue(orderWith("PENDIENTE", document(FIRST_HASH)).isPending());
    }

    @Test
    void isPending_ApprovedStatus_ReturnsFalse() {
        assertFalse(orderWith("APROBADA", document(FIRST_HASH)).isPending());
    }

    @Test
    void getRequesterSignature_CallerChangesCopy_KeepsOriginal() {
        OrderDetail order = new OrderDetail(FOLIO, "operador1", "PENDIENTE", "1500.00", "x", "y",
                "2026-12-11T17:05:00.123Z", Collections.singletonList(document(FIRST_HASH)), new byte[]{1},
                NO_BYTES);
        order.getRequesterSignature()[0] = 9;

        assertEquals(1, order.getRequesterSignature()[0]);
    }

    private static OrderDetail orderWith(String status, ReceivedDocument... documents) {
        return new OrderDetail(FOLIO, "operador1", status, "1500.00", "José Pérez",
                "Pago de factura 12\nmarzo", "2026-12-11T17:05:00.123Z", Arrays.asList(documents), NO_BYTES,
                NO_BYTES);
    }

    private static ReceivedDocument document(String hash) {
        return new ReceivedDocument("factura.pdf", hash, "x".getBytes(StandardCharsets.US_ASCII));
    }
}
