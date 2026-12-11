package mx.uv.fei.securevault.core.audit;


import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.ChainReport;
import mx.uv.fei.securevault.core.protocol.IntegrityChecker;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class AuditChainChecker implements IntegrityChecker {

    private final AuditChainInspector inspector;
    private final AuditLog auditLog;

    public AuditChainChecker(AuditChainInspector inspector, AuditLog auditLog) {
        this.inspector = inspector;
        this.auditLog = auditLog;
    }

    @Override
    public ChainReport verifyChain(SessionClaims session, String sourceIp) throws AuditFailureException {
        AuditVerification verification = inspector.inspect();
        auditLog.auditChainVerified(session.getUsername().getValue(), sourceIp, verification);

        return new ChainReport(verification.getStatus().name(), verification.isConsistent(),
                verification.getBrokenEntryId());
    }
}
