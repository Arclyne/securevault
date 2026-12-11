package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Collections;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.TestOrders;
import org.junit.jupiter.api.Test;


public class OrderRejectedExceptionTest {

    private static final String USER = "operador1";
    private static final String SOURCE_IP = "192.168.10.20";
    private static final String TRACE_ID = "0A1B2C3D";

    private static OrderRejectedException rejectedFor(OrderRefusal reason) {
        return new OrderRejectedException(new OrderRejection(Username.of(USER), Folio.of(TestOrders.FOLIO), reason));
    }

    @Test
    public void getCategory_CreatedAtOutOfRange_IsInvalidInput() {
        assertEquals(ErrorCategory.INVALID_INPUT, rejectedFor(OrderRefusal.CREATED_AT_OUT_OF_RANGE).getCategory());
    }

    @Test
    public void getCategory_DuplicateFolio_IsInvalidInput() {
        assertEquals(ErrorCategory.INVALID_INPUT, rejectedFor(OrderRefusal.DUPLICATE_FOLIO).getCategory());
    }

    @Test
    public void getCategory_InvalidSignature_IsIntegrity() {
        assertEquals(ErrorCategory.INTEGRITY, rejectedFor(OrderRefusal.INVALID_SIGNATURE).getCategory());
    }

    @Test
    public void getCategory_PublicKeyUnavailable_IsInternal() {
        assertEquals(ErrorCategory.INTERNAL, rejectedFor(OrderRefusal.PUBLIC_KEY_UNAVAILABLE).getCategory());
    }

    @Test
    public void recordIn_AnyReason_RecordsOrderRejection() throws Exception {
        OrderRejectedException rejected = rejectedFor(OrderRefusal.INVALID_SIGNATURE);
        RecordingAuditTrail trail = new RecordingAuditTrail();
        rejected.recordIn(trail, SOURCE_IP, TRACE_ID);

        assertEquals(Collections.singletonList(rejected.getRejection()), trail.getOrderRejections());
    }

    @Test
    public void recordIn_AnyReason_SkipsGenericRejection() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        rejectedFor(OrderRefusal.INVALID_SIGNATURE).recordIn(trail, SOURCE_IP, TRACE_ID);

        assertEquals(Collections.emptyList(), trail.getCategories());
    }
}
