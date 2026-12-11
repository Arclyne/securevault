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
        Optional<AuditLogRecord> brokenRecord = findFirstBrokenRecord(records);
        AuditVerification verification;
        if (brokenRecord.isPresent()) {
            verification = AuditVerification.alteredAt(brokenRecord.get().getId());
        } else {
            verification = verifyTail(records, anchorHash);
        }

        return verification;
    }

    private Optional<AuditLogRecord> findFirstBrokenRecord(List<AuditLogRecord> records)
            throws GeneralSecurityException {
        Optional<AuditLogRecord> brokenRecord = Optional.empty();
        String expectedPreviousHash = AuditEntryHasher.GENESIS_HASH;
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

    private AuditVerification verifyTail(List<AuditLogRecord> records, Optional<String> anchorHash) {
        String lastHash = AuditEntryHasher.GENESIS_HASH;
        if (!records.isEmpty()) {
            lastHash = records.get(records.size() - 1).getCurrentHash();
        }
        AuditChainStatus status = AuditChainStatus.INTACT;
        if (!anchorHash.isPresent() && !records.isEmpty()) {
            status = AuditChainStatus.ANCHOR_MISSING;
        } else if (anchorHash.isPresent() && !anchorHash.get().equals(lastHash)) {
            status = AuditChainStatus.ENTRIES_MISSING_AT_END;
        }

        return AuditVerification.of(status);
    }
}
