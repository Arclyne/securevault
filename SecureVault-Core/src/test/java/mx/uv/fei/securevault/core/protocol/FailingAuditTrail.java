package mx.uv.fei.securevault.core.protocol;


import java.sql.SQLException;


final class FailingAuditTrail implements AuditTrail {

    private static final String FAILURE_MESSAGE = "Audit storage unavailable";

    @Override
    public void requestRejected(String sourceIp, ErrorCategory category, String traceId)
            throws AuditFailureException {
        throw new AuditFailureException(FAILURE_MESSAGE, new SQLException(FAILURE_MESSAGE));
    }
}
