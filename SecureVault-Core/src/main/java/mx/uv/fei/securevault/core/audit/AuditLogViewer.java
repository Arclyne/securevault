package mx.uv.fei.securevault.core.audit;


import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.AuditRow;
import mx.uv.fei.securevault.core.protocol.AuditViewer;


public final class AuditLogViewer implements AuditViewer {

    static final String READ_FAILED_MESSAGE = "Could not read the audit log";

    private final AuditLogRepository repository;

    public AuditLogViewer(AuditLogRepository repository) {
        this.repository = repository;
    }

    @Override
    public List<AuditRow> latestRows(int limit) throws AuditFailureException {
        List<AuditRow> rows = new ArrayList<>();
        try {
            for (AuditLogRecord record : repository.findLatest(limit)) {
                rows.add(toRow(record));
            }
        } catch (SQLException e) {
            throw new AuditFailureException(READ_FAILED_MESSAGE, e);
        }

        return rows;
    }

    private static AuditRow toRow(AuditLogRecord record) {
        AuditLogEntry entry = record.getEntry();

        return new AuditRow(record.getId(), entry.getTimestamp(), entry.getUser(), entry.getSourceIp(),
                entry.getAction(), entry.getResult(), entry.getDetail(), record.getPreviousHash(),
                record.getCurrentHash());
    }
}
