package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;


public final class ChainReport {

    private final String status;
    private final boolean consistent;
    private final Optional<Long> brokenEntryId;

    public ChainReport(String status, boolean consistent, Optional<Long> brokenEntryId) {
        this.status = status;
        this.consistent = consistent;
        this.brokenEntryId = brokenEntryId;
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
}
