package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;


public final class AuditChain implements AuditEntryAppender {

    private static final String ANCHOR_MISMATCH_MESSAGE =
            "Audit anchor does not match the latest entry; refusing to extend a tampered chain";

    private final AuditLogRepository repository;
    private final AuditEntryHasher hasher;
    private final AuditAnchor anchor;

    public AuditChain(AuditLogRepository repository, AuditEntryHasher hasher, AuditAnchor anchor) {
        this.repository = repository;
        this.hasher = hasher;
        this.anchor = anchor;
    }

    @Override
    public synchronized String append(AuditLogEntry entry) throws SQLException, IOException, GeneralSecurityException {
        Optional<AuditLogRecord> latestRecord = repository.findLatestRecord();
        requireAnchorMatches(latestRecord, anchor.readLatestHash());
        String previousHash = latestRecord.map(AuditLogRecord::getCurrentHash).orElse(AuditEntryHasher.GENESIS_HASH);
        String currentHash = hasher.hash(entry, previousHash);
        repository.insert(entry, previousHash, currentHash);
        anchor.saveLatestHash(currentHash);

        return currentHash;
    }

    private void requireAnchorMatches(Optional<AuditLogRecord> latestRecord, Optional<String> anchorHash) {
        boolean freshChain = !latestRecord.isPresent() && !anchorHash.isPresent();
        boolean anchorCurrent = latestRecord.isPresent() && anchorHash.isPresent()
                && isCurrentOrOneBehind(latestRecord.get(), anchorHash.get());
        if (!freshChain && !anchorCurrent) {
            throw new IllegalStateException(ANCHOR_MISMATCH_MESSAGE);
        }
    }

    private boolean isCurrentOrOneBehind(AuditLogRecord latestRecord, String anchorHash) {
        return anchorHash.equals(latestRecord.getCurrentHash()) || anchorHash.equals(latestRecord.getPreviousHash());
    }
}
