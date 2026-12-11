package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;

import org.junit.jupiter.api.Test;


public class OrderStatusTest {

    private static final String PENDING_VALUE = "PENDIENTE";
    private static final String APPROVED_VALUE = "APROBADA";
    private static final String REJECTED_VALUE = "RECHAZADA";
    private static final String UNKNOWN_VALUE = "pendiente";

    @Test
    public void fromDatabaseValue_Pending_ReturnsPending() {
        assertEquals(Optional.of(OrderStatus.PENDING), OrderStatus.fromDatabaseValue(PENDING_VALUE));
    }

    @Test
    public void fromDatabaseValue_Rejected_ReturnsRejected() {
        assertEquals(Optional.of(OrderStatus.REJECTED), OrderStatus.fromDatabaseValue(REJECTED_VALUE));
    }

    @Test
    public void fromDatabaseValue_LowercaseValue_ReturnsEmpty() {
        assertEquals(Optional.empty(), OrderStatus.fromDatabaseValue(UNKNOWN_VALUE));
    }

    @Test
    public void getDatabaseValue_Approved_ReturnsSpanishValue() {
        assertEquals(APPROVED_VALUE, OrderStatus.APPROVED.getDatabaseValue());
    }
}
