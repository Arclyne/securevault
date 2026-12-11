package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.DecisionWrite;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderWrite;
import mx.uv.fei.securevault.core.session.SessionClaims;


public interface AuditTrail {

    void requestRejected(String sourceIp, ErrorCategory category, String traceId) throws AuditFailureException;

    void loginSucceeded(String sourceIp, Username username) throws AuditFailureException;

    void loginFailed(String sourceIp, LoginFailure failure, String traceId) throws AuditFailureException;

    void sessionRejected(String sourceIp, SessionRejection rejection, String traceId) throws AuditFailureException;

    void permissionDenied(String sourceIp, PermissionDenial denial, String traceId) throws AuditFailureException;

    void logoutSucceeded(String sourceIp, SessionClaims session) throws AuditFailureException;

    void storeOrder(String sourceIp, SessionClaims session, OrderWrite write)
            throws AuditFailureException, OrderRefusedException;

    void orderRejected(String sourceIp, OrderRejection rejection, String traceId) throws AuditFailureException;

    void recordDecision(String sourceIp, SessionClaims session, DecisionWrite write)
            throws AuditFailureException, OrderRefusedException;

    void decisionRejected(String sourceIp, DecisionRejection rejection, String traceId) throws AuditFailureException;

    void auditLogViewed(String sourceIp, SessionClaims session, int limit) throws AuditFailureException;

    void orderTampered(String sourceIp, TamperingReport report, String traceId) throws AuditFailureException;
}
