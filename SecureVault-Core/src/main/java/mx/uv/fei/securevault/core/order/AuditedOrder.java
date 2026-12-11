package mx.uv.fei.securevault.core.order;


import java.util.Optional;


final class AuditedOrder {

    private final StoredOrder order;
    private final Optional<StoredDecision> decision;

    AuditedOrder(StoredOrder order, Optional<StoredDecision> decision) {
        this.order = order;
        this.decision = decision;
    }

    StoredOrder getOrder() {
        return order;
    }

    Optional<StoredDecision> getDecision() {
        return decision;
    }
}
