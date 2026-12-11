package mx.uv.fei.securevault.core.domain;


import java.util.Optional;


public enum Role {
    OPERATOR("OPERADOR"),
    AUTHORIZER("AUTORIZADOR"),
    AUDITOR("AUDITOR");

    private final String databaseValue;

    Role(String databaseValue) {
        this.databaseValue = databaseValue;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }

    public static Optional<Role> fromDatabaseValue(String value) {
        Optional<Role> match = Optional.empty();
        for (Role role : values()) {
            if (role.databaseValue.equals(value)) {
                match = Optional.of(role);
            }
        }

        return match;
    }
}
