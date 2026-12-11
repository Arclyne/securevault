package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.session.SessionClaims;


public interface IntegrityChecker {

    ChainReport verifyChain(SessionClaims session, String sourceIp) throws AuditFailureException;
}
