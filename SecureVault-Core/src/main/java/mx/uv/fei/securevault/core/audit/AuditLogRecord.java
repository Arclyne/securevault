package mx.uv.fei.securevault.core.audit;


public final class AuditLogRecord {

    private final long id;
    private final AuditLogEntry entry;
    private final String previousHash;
    private final String currentHash;
    private final boolean readable;

    public AuditLogRecord(long id, AuditLogEntry entry, String previousHash, String currentHash) {
        this(id, entry, previousHash, currentHash, true);
    }

    private AuditLogRecord(long id, AuditLogEntry entry, String previousHash, String currentHash,
                           boolean readable) {
        this.id = id;
        this.entry = entry;
        this.previousHash = previousHash;
        this.currentHash = currentHash;
        this.readable = readable;
    }

    public static AuditLogRecord unreadable(long id, String previousHash, String currentHash) {
        return new AuditLogRecord(id, null, previousHash, currentHash, false);
    }

    public boolean isReadable() {
        return readable;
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
