package mx.uv.fei.securevault.core.audit;


import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Optional;


public final class AuditChainVerifier {

    private final AuditEntryHasher hasher;

    public AuditChainVerifier(AuditEntryHasher hasher) {
        this.hasher = hasher;
    }

    public AuditVerification verify(List<AuditLogRecord> records, Optional<String> anchorHash)
            throws GeneralSecurityException {
        return verifyFrom(AuditEntryHasher.GENESIS_HASH, records, anchorHash);
    }

    public AuditVerification verifyFrom(String startHash, List<AuditLogRecord> records, Optional<String> anchorHash)
            throws GeneralSecurityException {
        Optional<AuditVerification> firstBreak = findFirstBreak(startHash, records);
        AuditVerification verification;
        if (firstBreak.isPresent()) {
            verification = firstBreak.get();
        } else {
            verification = AuditVerification.of(tailStatus(startHash, records, anchorHash));
        }

        return verification;
    }

    private Optional<AuditVerification> findFirstBreak(String startHash, List<AuditLogRecord> records)
            throws GeneralSecurityException {
        Optional<AuditVerification> firstBreak = Optional.empty();
        String expectedPreviousHash = startHash;
        for (int index = 0; index < records.size() && !firstBreak.isPresent(); index++) {
            AuditLogRecord record = records.get(index);
            firstBreak = breakAt(record, expectedPreviousHash);
            expectedPreviousHash = record.getCurrentHash();
        }

        return firstBreak;
    }

    private Optional<AuditVerification> breakAt(AuditLogRecord record, String expectedPreviousHash)
            throws GeneralSecurityException {
        Optional<AuditVerification> broken = Optional.empty();
        if (!record.isReadable() || !hasValidHash(record)) {
            broken = Optional.of(AuditVerification.alteredAt(record.getId()));
        } else if (!expectedPreviousHash.equals(record.getPreviousHash())) {
            broken = Optional.of(AuditVerification.missingBefore(record.getId()));
        }

        return broken;
    }

    private boolean hasValidHash(AuditLogRecord record) throws GeneralSecurityException {
        return record.getCurrentHash().equals(hasher.hash(record.getEntry(), record.getPreviousHash()));
    }

    private AuditChainStatus tailStatus(String startHash, List<AuditLogRecord> records,
                                        Optional<String> anchorHash) {
        AuditChainStatus status = AuditChainStatus.INTACT;
        if (!anchorHash.isPresent() && !records.isEmpty()) {
            status = AuditChainStatus.ANCHOR_MISSING;
        } else if (anchorHash.isPresent() && !anchorHash.get().equals(lastHash(startHash, records))) {
            status = anchorStatus(startHash, records, anchorHash.get());
        }

        return status;
    }

    private AuditChainStatus anchorStatus(String startHash, List<AuditLogRecord> records, String anchorHash) {
        AuditChainStatus status = AuditChainStatus.ENTRIES_MISSING_AT_END;
        boolean anchorInChain = anchorHash.equals(startHash)
                || records.stream().anyMatch(record -> anchorHash.equals(record.getCurrentHash()));
        if (isOneBehind(records, anchorHash)) {
            status = AuditChainStatus.ANCHOR_BEHIND;
        } else if (anchorInChain) {
            status = AuditChainStatus.ANCHOR_STALE;
        }

        return status;
    }

    private boolean isOneBehind(List<AuditLogRecord> records, String anchorHash) {
        return !records.isEmpty() && anchorHash.equals(records.get(records.size() - 1).getPreviousHash());
    }

    private String lastHash(String startHash, List<AuditLogRecord> records) {
        String lastHash = startHash;
        if (!records.isEmpty()) {
            lastHash = records.get(records.size() - 1).getCurrentHash();
        }

        return lastHash;
    }
}
