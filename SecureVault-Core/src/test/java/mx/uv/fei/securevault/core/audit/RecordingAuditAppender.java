package mx.uv.fei.securevault.core.audit;


import java.util.ArrayList;
import java.util.List;


public final class RecordingAuditAppender implements AuditEntryAppender {

    private static final String NOT_ONE_ENTRY_MESSAGE = "Expected exactly one audit entry";

    private final List<AuditLogEntry> entries = new ArrayList<>();

    @Override
    public String append(AuditLogEntry entry) {
        entries.add(entry);

        return AuditEntryHasher.GENESIS_HASH;
    }

    public AuditLogEntry onlyEntry() {
        if (entries.size() != 1) {
            throw new IllegalStateException(NOT_ONE_ENTRY_MESSAGE);
        }

        return entries.get(0);
    }
}
