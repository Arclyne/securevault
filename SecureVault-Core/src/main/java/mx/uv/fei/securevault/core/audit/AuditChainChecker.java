package mx.uv.fei.securevault.core.audit;


import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.ChainReport;
import mx.uv.fei.securevault.core.protocol.IntegrityChecker;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class AuditChainChecker implements IntegrityChecker {

    private static final Logger log = LoggerFactory.getLogger(AuditChainChecker.class);
    private static final String NOT_RECORDED_LOG = "Broken audit chain ({}) could not be recorded";

    private final ChainInspection inspection;
    private final AuditLog auditLog;

    public AuditChainChecker(ChainInspection inspection, AuditLog auditLog) {
        this.inspection = inspection;
        this.auditLog = auditLog;
    }

    @Override
    public ChainReport verifyChain(SessionClaims session, String sourceIp) throws AuditFailureException {
        AuditVerification verification = inspection.inspect();
        boolean recorded = record(session, sourceIp, verification);

        return new ChainReport(verification.getStatus().name(), verification.isConsistent(),
                verification.getBrokenEntryId(), recorded);
    }

    private boolean record(SessionClaims session, String sourceIp, AuditVerification verification)
            throws AuditFailureException {
        boolean recorded = true;
        try {
            auditLog.auditChainVerified(session.getUsername().getValue(), sourceIp, verification);
        } catch (AuditFailureException e) {
            if (verification.isConsistent()) {
                throw e;
            }
            log.error(NOT_RECORDED_LOG, verification.getStatus(), e);
            recorded = false;
        }

        return recorded;
    }
}
