package mx.uv.fei.securevault.core.session;


public final class InvalidSessionException extends Exception {

    private static final long serialVersionUID = 1L;
    private static final String SESSION_REJECTED_MESSAGE = "Session rejected: ";

    private final transient SessionFailure failure;

    public InvalidSessionException(SessionFailure failure) {
        super(SESSION_REJECTED_MESSAGE + failure.getProblem());
        this.failure = failure;
    }

    public InvalidSessionException(SessionFailure failure, Throwable cause) {
        super(SESSION_REJECTED_MESSAGE + failure.getProblem(), cause);
        this.failure = failure;
    }

    public SessionFailure getFailure() {
        return failure;
    }
}
