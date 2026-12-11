package mx.uv.fei.securevault.core.domain;


import java.util.Optional;


public enum Decision {
    APPROVE("APROBADA", OrderStatus.APPROVED),
    REJECT("RECHAZADA", OrderStatus.REJECTED);

    private static final String INVALID_DECISION_MESSAGE = "Decision is not valid";

    private final String protocolValue;
    private final OrderStatus status;

    Decision(String protocolValue, OrderStatus status) {
        this.protocolValue = protocolValue;
        this.status = status;
    }

    public static Decision fromProtocolValue(String value) {
        Optional<Decision> found = Optional.empty();
        for (Decision candidate : values()) {
            if (candidate.protocolValue.equals(value)) {
                found = Optional.of(candidate);
            }
        }

        return found.orElseThrow(() -> new IllegalArgumentException(INVALID_DECISION_MESSAGE));
    }

    public static Optional<Decision> forStatus(OrderStatus status) {
        Optional<Decision> found = Optional.empty();
        for (Decision candidate : values()) {
            if (candidate.status == status) {
                found = Optional.of(candidate);
            }
        }

        return found;
    }

    public String getProtocolValue() {
        return protocolValue;
    }

    public OrderStatus getStatus() {
        return status;
    }
}
