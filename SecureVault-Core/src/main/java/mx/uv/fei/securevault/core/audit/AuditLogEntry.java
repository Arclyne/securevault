package mx.uv.fei.securevault.core.audit;


import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;


public final class AuditLogEntry {

    public static final int MAX_DETAIL_LENGTH = 255;
    public static final int MAX_USER_LENGTH = 30;
    public static final int MAX_SOURCE_IP_LENGTH = 45;
    private static final String LINE_BREAKS = "[\\r\\n]";
    private static final String LINE_BREAK_REPLACEMENT = " ";

    private final Instant timestamp;
    private final Optional<String> user;
    private final String sourceIp;
    private final String action;
    private final String result;
    private final String detail;

    public AuditLogEntry(Instant timestamp, Optional<String> user, String sourceIp, AuditAction action,
                         AuditResult result, String detail) {
        this.timestamp = timestamp.truncatedTo(ChronoUnit.MILLIS);
        this.user = user.map(name -> sanitize(name, MAX_USER_LENGTH));
        this.sourceIp = sanitize(sourceIp, MAX_SOURCE_IP_LENGTH);
        this.action = action.getDatabaseValue();
        this.result = result.getDatabaseValue();
        this.detail = sanitize(detail, MAX_DETAIL_LENGTH);
    }

    AuditLogEntry(Instant timestamp, Optional<String> user, String sourceIp, String action, String result,
                  String detail) {
        this.timestamp = timestamp;
        this.user = user;
        this.sourceIp = sourceIp;
        this.action = action;
        this.result = result;
        this.detail = detail;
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

    private static String sanitize(String text, int maxLength) {
        String singleLine = text.replaceAll(LINE_BREAKS, LINE_BREAK_REPLACEMENT);

        int keptCodePoints = Math.min(singleLine.codePointCount(0, singleLine.length()), maxLength);

        return singleLine.substring(0, singleLine.offsetByCodePoints(0, keptCodePoints));
    }
}
