package mx.uv.fei.securevault.client.domain;

import java.util.Optional;


public enum Role {

    OPERATOR("OPERADOR", "Operador"),
    AUTHORIZER("AUTORIZADOR", "Autorizador"),
    AUDITOR("AUDITOR", "Oficial de seguridad");

    private final String databaseValue;
    private final String displayName;

    Role(String databaseValue, String displayName) {
        this.databaseValue = databaseValue;
        this.displayName = displayName;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }

    public String getDisplayName() {
        return displayName;
    }

    public static Optional<Role> fromDatabaseValue(String value) {
        Optional<Role> found = Optional.empty();
        for (Role role : values()) {
            if (role.databaseValue.equals(value)) {
                found = Optional.of(role);
            }
        }

        return found;
    }
}
