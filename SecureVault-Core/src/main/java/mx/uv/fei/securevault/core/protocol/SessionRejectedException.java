package mx.uv.fei.securevault.core.protocol;


public final class SessionRejectedException extends RequestRejectedException {

    private static final long serialVersionUID = 1L;
    private static final String SESSION_REJECTED_MESSAGE = "Session rejected: ";

    private final transient SessionRejection rejection;

    public SessionRejectedException(SessionRejection rejection) {
        super(ErrorCategory.AUTHENTICATION, SESSION_REJECTED_MESSAGE + rejection.getFailure().getProblem());
        this.rejection = rejection;
    }

    public SessionRejection getRejection() {
        return rejection;
    }

    @Override
    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.sessionRejected(sourceIp, rejection, traceId);
    }
}
