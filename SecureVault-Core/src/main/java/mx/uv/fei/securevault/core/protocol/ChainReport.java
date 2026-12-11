package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;


public final class ChainReport {

    private final String status;
    private final boolean consistent;
    private final Optional<Long> brokenEntryId;
    private final boolean recorded;

    public ChainReport(String status, boolean consistent, Optional<Long> brokenEntryId, boolean recorded) {
        this.status = status;
        this.consistent = consistent;
        this.brokenEntryId = brokenEntryId;
        this.recorded = recorded;
    }

    public String getStatus() {
        return status;
    }

    public boolean isConsistent() {
        return consistent;
    }

    public Optional<Long> getBrokenEntryId() {
        return brokenEntryId;
    }

    public boolean isRecorded() {
        return recorded;
    }
}
