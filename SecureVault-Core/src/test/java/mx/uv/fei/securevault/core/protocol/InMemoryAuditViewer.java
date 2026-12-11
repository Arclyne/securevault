package mx.uv.fei.securevault.core.protocol;


import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;


public final class InMemoryAuditViewer implements AuditViewer {

    private static final String UNAVAILABLE_MESSAGE = "Audit log unavailable";

    private final List<AuditRow> rows = new ArrayList<>();
    private final List<Integer> requestedLimits = new ArrayList<>();
    private boolean unavailable;

    public void addRow(long id, Instant timestamp, Optional<String> user) {
        rows.add(new AuditRow(id, timestamp, user, TestAuditRows.SOURCE_IP, TestAuditRows.ACTION,
                TestAuditRows.RESULT, TestAuditRows.DETAIL, TestAuditRows.PREVIOUS_HASH, TestAuditRows.CURRENT_HASH));
    }

    public void breakStorage() {
        unavailable = true;
    }

    public List<Integer> getRequestedLimits() {
        return new ArrayList<>(requestedLimits);
    }

    @Override
    public List<AuditRow> latestRows(int limit) throws AuditFailureException {
        requestedLimits.add(limit);
        if (unavailable) {
            throw new AuditFailureException(UNAVAILABLE_MESSAGE, new IllegalStateException(UNAVAILABLE_MESSAGE));
        }

        return new ArrayList<>(rows);
    }
}
