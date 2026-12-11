package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class TamperedOrderException extends RequestRejectedException {

    private static final long serialVersionUID = 1L;

    private final transient TamperingReport report;

    public TamperedOrderException(SessionClaims viewer, OrderTamperedException cause) {
        super(ErrorCategory.INTEGRITY, cause.getMessage(), cause);
        this.report = new TamperingReport(viewer.getUsername(), cause.getFolio(), cause.getTampering());
    }

    public TamperingReport getReport() {
        return report;
    }

    @Override
    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.orderTampered(sourceIp, report, traceId);
    }
}
