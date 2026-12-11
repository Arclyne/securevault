package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Collections;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import org.junit.jupiter.api.Test;


public class DecisionRejectedExceptionTest {

    private static final String SOURCE_IP = "192.168.10.30";
    private static final String TRACE_ID = "0A1B2C3D";
    private static final String BAD_TOTP_REASON = "BAD_TOTP";
    private static final DecisionRejection REJECTION = new DecisionRejection(
            Username.of(InMemoryCredentialStore.AUTHORIZER), Folio.of(TestOrders.FOLIO), BAD_TOTP_REASON);

    @Test
    public void constructor_AnyRejection_KeepsCategory() {
        assertEquals(ErrorCategory.AUTHENTICATION,
                new DecisionRejectedException(ErrorCategory.AUTHENTICATION, REJECTION).getCategory());
    }

    @Test
    public void recordIn_AnyTrail_RecordsDecisionRejection() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();

        new DecisionRejectedException(ErrorCategory.AUTHENTICATION, REJECTION).recordIn(trail, SOURCE_IP, TRACE_ID);

        assertEquals(Collections.singletonList(REJECTION), trail.getDecisionRejections());
    }
}
