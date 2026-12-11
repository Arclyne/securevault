package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.protocol.AuditFailureException;


public final class AuditChainInspector {

    static final String INSPECTION_FAILED_MESSAGE = "Could not verify the audit log";

    private final AuditLogRepository repository;
    private final AuditChainVerifier verifier;
    private final AuditAnchor anchor;

    public AuditChainInspector(AuditLogRepository repository, AuditChainVerifier verifier, AuditAnchor anchor) {
        this.repository = repository;
        this.verifier = verifier;
        this.anchor = anchor;
    }

    public AuditVerification inspect() throws AuditFailureException {
        AuditVerification verification;
        try {
            verification = verifier.verify(repository.findAll(), anchor.readLatestHash());
        } catch (SQLException | IOException | GeneralSecurityException e) {
            throw new AuditFailureException(INSPECTION_FAILED_MESSAGE, e);
        }

        return verification;
    }
}
