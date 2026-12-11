package mx.uv.fei.securevault.client.domain;


public final class AuditEntry {

    private final long id;
    private final String occurredAt;
    private final String username;
    private final String sourceIp;
    private final String action;
    private final String result;
    private final String detail;
    private final String previousHash;
    private final String currentHash;

    public AuditEntry(long id, String occurredAt, String username, String sourceIp, String action, String result,
                      String detail, String previousHash, String currentHash) {
        this.id = id;
        this.occurredAt = occurredAt;
        this.username = username;
        this.sourceIp = sourceIp;
        this.action = action;
        this.result = result;
        this.detail = detail;
        this.previousHash = previousHash;
        this.currentHash = currentHash;
    }

    public long getId() {
        return id;
    }

    public String getOccurredAt() {
        return occurredAt;
    }

    public String getUsername() {
        return username;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getAction() {
        return action;
    }

    public String getResult() {
        return result;
    }

    public String getDetail() {
        return detail;
    }

    public String getPreviousHash() {
        return previousHash;
    }

    public String getCurrentHash() {
        return currentHash;
    }
}
