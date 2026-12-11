package mx.uv.fei.securevault.core.protocol;


public interface AuditTrail {

    void requestRejected(String sourceIp, ErrorCategory category, String traceId) throws AuditFailureException;
}
