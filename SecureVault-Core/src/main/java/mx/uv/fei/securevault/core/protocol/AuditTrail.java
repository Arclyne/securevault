package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.Username;


public interface AuditTrail {

    void requestRejected(String sourceIp, ErrorCategory category, String traceId) throws AuditFailureException;

    void loginSucceeded(String sourceIp, Username username) throws AuditFailureException;

    void loginFailed(String sourceIp, LoginFailure failure, String traceId) throws AuditFailureException;
}
