package mx.uv.fei.securevault.core.protocol;


import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.Username;


final class FailingAuditTrail implements AuditTrail {

    private static final String FAILURE_MESSAGE = "Audit storage unavailable";

    @Override
    public void requestRejected(String sourceIp, ErrorCategory category, String traceId)
            throws AuditFailureException {
        throw failure();
    }

    @Override
    public void loginSucceeded(String sourceIp, Username username) throws AuditFailureException {
        throw failure();
    }

    @Override
    public void loginFailed(String sourceIp, LoginFailure failure, String traceId) throws AuditFailureException {
        throw failure();
    }

    private AuditFailureException failure() {
        return new AuditFailureException(FAILURE_MESSAGE, new SQLException(FAILURE_MESSAGE));
    }
}
