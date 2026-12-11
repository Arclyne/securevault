package mx.uv.fei.securevault.core.domain;


import java.util.Optional;


public enum OrderStatus {
    PENDING("PENDIENTE"),
    APPROVED("APROBADA"),
    REJECTED("RECHAZADA");

    private final String databaseValue;

    OrderStatus(String databaseValue) {
        this.databaseValue = databaseValue;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }

    public static Optional<OrderStatus> fromDatabaseValue(String value) {
        Optional<OrderStatus> match = Optional.empty();
        for (OrderStatus status : values()) {
            if (status.databaseValue.equals(value)) {
                match = Optional.of(status);
            }
        }

        return match;
    }
}
