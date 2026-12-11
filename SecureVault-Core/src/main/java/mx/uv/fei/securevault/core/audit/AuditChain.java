package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;


public final class AuditChain {

    private final AuditLogRepository repository;
    private final AuditEntryHasher hasher;
    private final AuditAnchor anchor;

    public AuditChain(AuditLogRepository repository, AuditEntryHasher hasher, AuditAnchor anchor) {
        this.repository = repository;
        this.hasher = hasher;
        this.anchor = anchor;
    }

    public synchronized String append(AuditLogEntry entry) throws SQLException, IOException, GeneralSecurityException {
        String currentHash;
        try {
            currentHash = linkToLatest(entry);
        } catch (SQLIntegrityConstraintViolationException e) {
            currentHash = linkToLatest(entry);
        }
        anchor.saveLatestHash(currentHash);

        return currentHash;
    }

    private String linkToLatest(AuditLogEntry entry) throws SQLException, GeneralSecurityException {
        String previousHash = repository.findLatestHash().orElse(AuditEntryHasher.GENESIS_HASH);
        String currentHash = hasher.hash(entry, previousHash);
        repository.insert(entry, previousHash, currentHash);

        return currentHash;
    }
}
