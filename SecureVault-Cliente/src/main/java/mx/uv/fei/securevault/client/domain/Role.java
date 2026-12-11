package mx.uv.fei.securevault.client.domain;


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
}
