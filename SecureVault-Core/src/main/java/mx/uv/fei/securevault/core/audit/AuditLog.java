package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Optional;

import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.AuditTrail;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;


public final class AuditLog implements AuditTrail {

    static final String APPEND_FAILED_MESSAGE = "Could not append to the audit log";
    private static final String CATEGORY_LABEL = "category=";
    private static final String TRACE_ID_LABEL = " traceId=";
    private static final String STATUS_LABEL = "status=";

    private final AuditChain chain;
    private final Clock clock;

    public AuditLog(AuditChain chain, Clock clock) {
        this.chain = chain;
        this.clock = clock;
    }

    @Override
    public void requestRejected(String sourceIp, ErrorCategory category, String traceId)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.empty(), sourceIp, AuditAction.REQUEST_REJECTED,
                AuditResult.DENIED, CATEGORY_LABEL + category + TRACE_ID_LABEL + traceId));
    }

    public void auditChainVerified(String auditor, String sourceIp, AuditVerification verification)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(auditor), sourceIp,
                AuditAction.AUDIT_CHAIN_VERIFIED, resultOf(verification), STATUS_LABEL + verification.getStatus()));
    }

    private void append(AuditLogEntry entry) throws AuditFailureException {
        try {
            chain.append(entry);
        } catch (SQLException | IOException | GeneralSecurityException | IllegalStateException e) {
            throw new AuditFailureException(APPEND_FAILED_MESSAGE, e);
        }
    }

    private AuditResult resultOf(AuditVerification verification) {
        AuditResult result = AuditResult.FAILURE;
        if (verification.getStatus() == AuditChainStatus.INTACT) {
            result = AuditResult.SUCCESS;
        }

        return result;
    }
}
