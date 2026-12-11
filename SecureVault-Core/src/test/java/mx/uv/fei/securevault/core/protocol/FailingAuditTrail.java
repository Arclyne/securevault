package mx.uv.fei.securevault.core.protocol;


import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.DecisionWrite;
import mx.uv.fei.securevault.core.order.OrderWrite;
import mx.uv.fei.securevault.core.session.SessionClaims;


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

    @Override
    public void sessionRejected(String sourceIp, SessionRejection rejection, String traceId)
            throws AuditFailureException {
        throw failure();
    }

    @Override
    public void permissionDenied(String sourceIp, PermissionDenial denial, String traceId)
            throws AuditFailureException {
        throw failure();
    }

    @Override
    public void logoutSucceeded(String sourceIp, SessionClaims session) throws AuditFailureException {
        throw failure();
    }

    @Override
    public void storeOrder(String sourceIp, SessionClaims session, OrderWrite write) throws AuditFailureException {
        throw failure();
    }

    @Override
    public void orderRejected(String sourceIp, OrderRejection rejection, String traceId)
            throws AuditFailureException {
        throw failure();
    }

    @Override
    public void recordDecision(String sourceIp, SessionClaims session, DecisionWrite write)
            throws AuditFailureException {
        throw failure();
    }

    @Override
    public void decisionRejected(String sourceIp, DecisionRejection rejection, String traceId)
            throws AuditFailureException {
        throw failure();
    }

    @Override
    public void auditLogViewed(String sourceIp, SessionClaims session, int limit) throws AuditFailureException {
        throw failure();
    }

    @Override
    public void orderTampered(String sourceIp, TamperingReport report, String traceId)
            throws AuditFailureException {
        throw failure();
    }

    private AuditFailureException failure() {
        return new AuditFailureException(FAILURE_MESSAGE, new SQLException(FAILURE_MESSAGE));
    }
}
