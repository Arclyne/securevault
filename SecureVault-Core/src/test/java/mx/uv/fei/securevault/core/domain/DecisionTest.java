package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Optional;

import org.junit.jupiter.api.Test;


public class DecisionTest {

    private static final String APPROVED_VALUE = "APROBADA";
    private static final String REJECTED_VALUE = "RECHAZADA";
    private static final String PENDING_VALUE = "PENDIENTE";
    private static final String LOWERCASE_VALUE = "aprobada";
    private static final String PADDED_VALUE = " APROBADA";
    private static final String EMPTY_VALUE = "";

    @Test
    public void fromProtocolValue_Approved_ReturnsApprove() {
        assertEquals(Decision.APPROVE, Decision.fromProtocolValue(APPROVED_VALUE));
    }

    @Test
    public void fromProtocolValue_Rejected_ReturnsReject() {
        assertEquals(Decision.REJECT, Decision.fromProtocolValue(REJECTED_VALUE));
    }

    @Test
    public void fromProtocolValue_Pending_Throws() {
        assertThrows(IllegalArgumentException.class, () -> Decision.fromProtocolValue(PENDING_VALUE));
    }

    @Test
    public void fromProtocolValue_Lowercase_Throws() {
        assertThrows(IllegalArgumentException.class, () -> Decision.fromProtocolValue(LOWERCASE_VALUE));
    }

    @Test
    public void fromProtocolValue_Null_Throws() {
        assertThrows(IllegalArgumentException.class, () -> Decision.fromProtocolValue(null));
    }

    @Test
    public void getStatus_Approve_ReturnsApproved() {
        assertEquals(OrderStatus.APPROVED, Decision.APPROVE.getStatus());
    }

    @Test
    public void getStatus_Reject_ReturnsRejected() {
        assertEquals(OrderStatus.REJECTED, Decision.REJECT.getStatus());
    }

    @Test
    public void fromProtocolValue_Padded_Throws() {
        assertThrows(IllegalArgumentException.class, () -> Decision.fromProtocolValue(PADDED_VALUE));
    }

    @Test
    public void fromProtocolValue_Empty_Throws() {
        assertThrows(IllegalArgumentException.class, () -> Decision.fromProtocolValue(EMPTY_VALUE));
    }

    @Test
    public void getProtocolValue_Approve_ReturnsSpanishValue() {
        assertEquals(APPROVED_VALUE, Decision.APPROVE.getProtocolValue());
    }

    @Test
    public void getProtocolValue_Reject_ReturnsSpanishValue() {
        assertEquals(REJECTED_VALUE, Decision.REJECT.getProtocolValue());
    }

    @Test
    public void forStatus_Approved_ReturnsApprove() {
        assertEquals(Optional.of(Decision.APPROVE), Decision.forStatus(OrderStatus.APPROVED));
    }

    @Test
    public void forStatus_Rejected_ReturnsReject() {
        assertEquals(Optional.of(Decision.REJECT), Decision.forStatus(OrderStatus.REJECTED));
    }

    @Test
    public void forStatus_Pending_ReturnsEmpty() {
        assertEquals(Optional.empty(), Decision.forStatus(OrderStatus.PENDING));
    }
}
