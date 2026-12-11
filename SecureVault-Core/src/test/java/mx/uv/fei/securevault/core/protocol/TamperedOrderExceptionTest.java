package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;

import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.Test;


public class TamperedOrderExceptionTest {

    private static final String SOURCE_IP = "192.168.10.30";
    private static final String TRACE_ID = "0A1B2C3D";
    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");

    @Test
    public void constructor_AnyTampering_UsesIntegrityCategory() {
        assertEquals(ErrorCategory.INTEGRITY, tampered().getCategory());
    }

    @Test
    public void constructor_AuthorizerSession_ReportsViewer() {
        assertEquals(TestSessions.AUTHORIZER.getUsername(), tampered().getReport().getViewer());
    }

    @Test
    public void recordIn_AnyTrail_RecordsTamperedFolio() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();

        tampered().recordIn(trail, SOURCE_IP, TRACE_ID);

        assertEquals(TestOrders.FOLIO, trail.getTamperings().get(0).getFolio());
    }

    private static TamperedOrderException tampered() {
        return new TamperedOrderException(TestSessions.authorizerClaims(ISSUED_AT),
                new OrderTamperedException(TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
    }
}
