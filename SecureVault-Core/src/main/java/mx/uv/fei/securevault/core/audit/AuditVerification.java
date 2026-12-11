package mx.uv.fei.securevault.core.audit;


import java.util.Optional;


public final class AuditVerification {

    private final AuditChainStatus status;
    private final Optional<Long> brokenEntryId;

    private AuditVerification(AuditChainStatus status, Optional<Long> brokenEntryId) {
        this.status = status;
        this.brokenEntryId = brokenEntryId;
    }

    public static AuditVerification of(AuditChainStatus status) {
        return new AuditVerification(status, Optional.empty());
    }

    public static AuditVerification alteredAt(long entryId) {
        return new AuditVerification(AuditChainStatus.ENTRY_ALTERED, Optional.of(entryId));
    }

    public static AuditVerification missingBefore(long entryId) {
        return new AuditVerification(AuditChainStatus.ENTRIES_MISSING_BEFORE, Optional.of(entryId));
    }

    public AuditChainStatus getStatus() {
        return status;
    }

    public Optional<Long> getBrokenEntryId() {
        return brokenEntryId;
    }

    public boolean isConsistent() {
        return status == AuditChainStatus.INTACT || status == AuditChainStatus.ANCHOR_BEHIND;
    }
}
