package mx.uv.fei.securevault.core.protocol;


public final class DecisionRejectedException extends RequestRejectedException {

    private static final long serialVersionUID = 1L;
    private static final String DECISION_REJECTED_MESSAGE = "Decision rejected: ";

    private final transient DecisionRejection rejection;

    public DecisionRejectedException(ErrorCategory category, DecisionRejection rejection) {
        super(category, DECISION_REJECTED_MESSAGE + rejection.getReason());
        this.rejection = rejection;
    }

    public DecisionRejectedException(ErrorCategory category, DecisionRejection rejection, Throwable cause) {
        super(category, DECISION_REJECTED_MESSAGE + rejection.getReason(), cause);
        this.rejection = rejection;
    }

    public DecisionRejection getRejection() {
        return rejection;
    }

    @Override
    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.decisionRejected(sourceIp, rejection, traceId);
    }
}
