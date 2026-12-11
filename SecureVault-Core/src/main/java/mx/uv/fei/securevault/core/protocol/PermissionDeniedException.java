package mx.uv.fei.securevault.core.protocol;


public final class PermissionDeniedException extends RequestRejectedException {

    private static final long serialVersionUID = 1L;
    private static final String PERMISSION_DENIED_MESSAGE = "Role not allowed for action: ";

    private final transient PermissionDenial denial;

    public PermissionDeniedException(PermissionDenial denial) {
        super(ErrorCategory.PERMISSION, PERMISSION_DENIED_MESSAGE + denial.getAction());
        this.denial = denial;
    }

    public PermissionDenial getDenial() {
        return denial;
    }

    @Override
    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.permissionDenied(sourceIp, denial, traceId);
    }
}
