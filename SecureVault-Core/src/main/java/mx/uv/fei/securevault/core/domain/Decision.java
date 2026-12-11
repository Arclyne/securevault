package mx.uv.fei.securevault.core.domain;


import java.util.Optional;


public enum Decision {
    APPROVE(OrderStatus.APPROVED),
    REJECT(OrderStatus.REJECTED);

    private static final String INVALID_DECISION_MESSAGE = "Decision must be APROBADA or RECHAZADA";

    private final OrderStatus status;

    Decision(OrderStatus status) {
        this.status = status;
    }

    public static Decision fromProtocolValue(String value) {
        Optional<Decision> found = Optional.empty();
        for (Decision candidate : values()) {
            if (candidate.getProtocolValue().equals(value)) {
                found = Optional.of(candidate);
            }
        }

        return found.orElseThrow(() -> new IllegalArgumentException(INVALID_DECISION_MESSAGE));
    }

    public String getProtocolValue() {
        return status.getDatabaseValue();
    }

    public OrderStatus getStatus() {
        return status;
    }
}
