package mx.uv.fei.securevault.core.protocol;


public class RequestRejectedException extends Exception {

    private final ErrorCategory category;

    public RequestRejectedException(ErrorCategory category, String detail) {
        super(detail);
        this.category = category;
    }

    public RequestRejectedException(ErrorCategory category, String detail, Throwable cause) {
        super(detail, cause);
        this.category = category;
    }

    public ErrorCategory getCategory() {
        return category;
    }

    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.requestRejected(sourceIp, category, traceId);
    }
}
