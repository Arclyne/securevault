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
        Optional<AuditLogRecord> brokenRecord = findFirstBrokenRecord(startHash, records);
        AuditVerification verification;
        if (brokenRecord.isPresent()) {
            verification = AuditVerification.alteredAt(brokenRecord.get().getId());
        } else {
            verification = AuditVerification.of(tailStatus(startHash, records, anchorHash));
        }

        return verification;
    }

    private Optional<AuditLogRecord> findFirstBrokenRecord(String startHash, List<AuditLogRecord> records)
            throws GeneralSecurityException {
        Optional<AuditLogRecord> brokenRecord = Optional.empty();
        String expectedPreviousHash = startHash;
        for (int index = 0; index < records.size() && !brokenRecord.isPresent(); index++) {
            AuditLogRecord record = records.get(index);
            if (!isLinked(record, expectedPreviousHash)) {
                brokenRecord = Optional.of(record);
            }
            expectedPreviousHash = record.getCurrentHash();
        }

        return brokenRecord;
    }

    private boolean isLinked(AuditLogRecord record, String expectedPreviousHash) throws GeneralSecurityException {
        return record.getPreviousHash().equals(expectedPreviousHash)
                && record.getCurrentHash().equals(hasher.hash(record.getEntry(), record.getPreviousHash()));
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
                || records.stream().anyMatch(record -> record.getCurrentHash().equals(anchorHash));
        if (anchorInChain) {
            status = AuditChainStatus.ANCHOR_BEHIND;
        }

        return status;
    }

    private String lastHash(String startHash, List<AuditLogRecord> records) {
        String lastHash = startHash;
        if (!records.isEmpty()) {
            lastHash = records.get(records.size() - 1).getCurrentHash();
        }

        return lastHash;
    }
}
