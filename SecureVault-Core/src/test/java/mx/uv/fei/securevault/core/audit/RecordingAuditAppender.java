package mx.uv.fei.securevault.core.audit;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;


public final class RecordingAuditAppender implements AuditEntryAppender {

    private static final String NOT_ONE_ENTRY_MESSAGE = "Expected exactly one audit entry";
    private static final Connection NO_CONNECTION = null;

    private final List<AuditLogEntry> entries = new ArrayList<>();

    @Override
    public String append(AuditLogEntry entry) {
        entries.add(entry);

        return AuditEntryHasher.GENESIS_HASH;
    }

    @Override
    public <E extends Exception> String appendAfter(AuditedTransaction<E> transaction)
            throws SQLException, GeneralSecurityException, E {
        entries.add(transaction.run(NO_CONNECTION));

        return AuditEntryHasher.GENESIS_HASH;
    }

    public int entryCount() {
        return entries.size();
    }

    public AuditLogEntry onlyEntry() {
        if (entries.size() != 1) {
            throw new IllegalStateException(NOT_ONE_ENTRY_MESSAGE);
        }

        return entries.get(0);
    }
}
