package mx.uv.fei.securevault.core.audit;


import mx.uv.fei.securevault.core.protocol.AuditFailureException;


public interface ChainInspection {

    AuditVerification inspect() throws AuditFailureException;
}
