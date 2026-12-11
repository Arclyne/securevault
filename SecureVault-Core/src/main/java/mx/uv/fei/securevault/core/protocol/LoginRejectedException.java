package mx.uv.fei.securevault.core.protocol;


public final class LoginRejectedException extends RequestRejectedException {

    private static final long serialVersionUID = 1L;
    private static final String LOGIN_REJECTED_MESSAGE = "Login rejected: ";

    private final transient LoginFailure failure;

    public LoginRejectedException(LoginFailure failure) {
        super(ErrorCategory.AUTHENTICATION, LOGIN_REJECTED_MESSAGE + failure.getOutcome());
        this.failure = failure;
    }

    @Override
    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.loginFailed(sourceIp, failure, traceId);
    }
}
