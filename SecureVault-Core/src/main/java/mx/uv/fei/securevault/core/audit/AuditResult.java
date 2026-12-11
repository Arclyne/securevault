package mx.uv.fei.securevault.core.audit;


public enum AuditResult {

    SUCCESS("EXITO"),
    FAILURE("FALLO"),
    DENIED("RECHAZO");

    private final String databaseValue;

    AuditResult(String databaseValue) {
        this.databaseValue = databaseValue;
    }

    public String getDatabaseValue() {
        return databaseValue;
    }
}
