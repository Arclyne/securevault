package mx.uv.fei.securevault.core.protocol;


import java.time.Instant;
import java.util.Optional;


public final class AuditRow {

    private final long id;
    private final Instant timestamp;
    private final Optional<String> user;
    private final String sourceIp;
    private final String action;
    private final String result;
    private final String detail;
    private final String previousHash;
    private final String currentHash;

    public AuditRow(long id, Instant timestamp, Optional<String> user, String sourceIp, String action, String result,
                    String detail, String previousHash, String currentHash) {
        this.id = id;
        this.timestamp = timestamp;
        this.user = user;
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

    public Instant getTimestamp() {
        return timestamp;
    }

    public Optional<String> getUser() {
        return user;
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
