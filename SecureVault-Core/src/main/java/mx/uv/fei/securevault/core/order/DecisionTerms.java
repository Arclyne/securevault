package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;


public final class DecisionTerms {

    private static final String MISSING_TERMS_MESSAGE = "Decision and decision time are required";

    private final Decision decision;
    private final OrderTimestamp decidedAt;

    public DecisionTerms(Decision decision, OrderTimestamp decidedAt) {
        if (decision == null || decidedAt == null) {
            throw new IllegalArgumentException(MISSING_TERMS_MESSAGE);
        }
        this.decision = decision;
        this.decidedAt = decidedAt;
    }

    public Decision getDecision() {
        return decision;
    }

    public OrderTimestamp getDecidedAt() {
        return decidedAt;
    }
}
