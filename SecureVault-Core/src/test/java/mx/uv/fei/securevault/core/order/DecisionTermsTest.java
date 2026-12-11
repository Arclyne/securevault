package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import org.junit.jupiter.api.Test;


public class DecisionTermsTest {

    private static final OrderTimestamp DECIDED_AT = OrderTimestamp.of("2026-12-11T17:05:00.000Z");

    @Test
    public void constructor_ValidTerms_KeepsDecision() {
        assertEquals(Decision.REJECT, new DecisionTerms(Decision.REJECT, DECIDED_AT).getDecision());
    }

    @Test
    public void constructor_ValidTerms_KeepsDecisionTime() {
        assertEquals(DECIDED_AT, new DecisionTerms(Decision.REJECT, DECIDED_AT).getDecidedAt());
    }

    @Test
    public void constructor_NullDecision_Throws() {
        assertThrows(IllegalArgumentException.class, () -> new DecisionTerms(null, DECIDED_AT));
    }

    @Test
    public void constructor_NullDecisionTime_Throws() {
        assertThrows(IllegalArgumentException.class, () -> new DecisionTerms(Decision.APPROVE, null));
    }
}
