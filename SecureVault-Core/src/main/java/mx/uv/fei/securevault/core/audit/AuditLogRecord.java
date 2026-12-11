package mx.uv.fei.securevault.core.audit;


public final class AuditLogRecord {

    private final long id;
    private final AuditLogEntry entry;
    private final String previousHash;
    private final String currentHash;

    public AuditLogRecord(long id, AuditLogEntry entry, String previousHash, String currentHash) {
        this.id = id;
        this.entry = entry;
        this.previousHash = previousHash;
        this.currentHash = currentHash;
    }

    public long getId() {
        return id;
    }

    public AuditLogEntry getEntry() {
        return entry;
    }

    public String getPreviousHash() {
        return previousHash;
    }

    public String getCurrentHash() {
        return currentHash;
    }
}
