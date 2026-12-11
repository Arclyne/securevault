package mx.uv.fei.securevault.core.audit;


public enum AuditAction {

    REQUEST_REJECTED("PETICION_RECHAZADA"),
    AUDIT_CHAIN_VERIFIED("BITACORA_VERIFICADA");

    private final String databaseValue;

    AuditAction(String databaseValue) {
        this.databaseValue = databaseValue;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }
}
