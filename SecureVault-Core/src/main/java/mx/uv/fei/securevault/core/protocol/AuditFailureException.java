package mx.uv.fei.securevault.core.protocol;


public final class AuditFailureException extends Exception {

    private static final long serialVersionUID = 1L;

    public AuditFailureException(String message, Throwable cause) {
        super(message, cause);
    }
}
