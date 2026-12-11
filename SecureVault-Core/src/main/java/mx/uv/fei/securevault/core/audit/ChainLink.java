package mx.uv.fei.securevault.core.audit;


final class ChainLink {

    private final AuditLogEntry entry;
    private final String previousHash;
    private final String currentHash;

    ChainLink(AuditLogEntry entry, String previousHash, String currentHash) {
        this.entry = entry;
        this.previousHash = previousHash;
        this.currentHash = currentHash;
    }

    AuditLogEntry getEntry() {
        return entry;
    }

    String getPreviousHash() {
        return previousHash;
    }

    String getCurrentHash() {
        return currentHash;
    }
}
