package mx.uv.fei.securevault.core.audit;


public enum AuditAction {

    REQUEST_REJECTED("PETICION_RECHAZADA"),
    AUDIT_CHAIN_VERIFIED("BITACORA_VERIFICADA"),
    LOGIN_SUCCEEDED("INICIO_SESION"),
    LOGIN_FAILED("INICIO_SESION_FALLIDO"),
    ACCOUNT_LOCKED("CUENTA_BLOQUEADA");

    private final String databaseValue;

    AuditAction(String databaseValue) {
        this.databaseValue = databaseValue;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }
}
