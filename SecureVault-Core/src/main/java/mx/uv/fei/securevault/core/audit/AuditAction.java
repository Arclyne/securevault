package mx.uv.fei.securevault.core.audit;


public enum AuditAction {

    REQUEST_REJECTED("PETICION_RECHAZADA"),
    AUDIT_CHAIN_VERIFIED("BITACORA_VERIFICADA"),
    LOGIN_SUCCEEDED("INICIO_SESION"),
    LOGIN_FAILED("INICIO_SESION_FALLIDO"),
    ACCOUNT_LOCKED("CUENTA_BLOQUEADA"),
    SESSION_REJECTED("SESION_RECHAZADA"),
    PERMISSION_DENIED("PERMISO_DENEGADO"),
    LOGOUT_SUCCEEDED("CIERRE_SESION"),
    ORDER_CREATED("ORDEN_CREADA"),
    ORDER_REJECTED("ORDEN_RECHAZADA"),
    ORDER_TAMPERED("ORDEN_ALTERADA"),
    ORDER_APPROVED("ORDEN_APROBADA"),
    ORDER_DECLINED("ORDEN_DENEGADA"),
    DECISION_REJECTED("DICTAMEN_RECHAZADO"),
    AUDIT_LOG_VIEWED("BITACORA_CONSULTADA");

    private final String databaseValue;

    AuditAction(String databaseValue) {
        this.databaseValue = databaseValue;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }
}
