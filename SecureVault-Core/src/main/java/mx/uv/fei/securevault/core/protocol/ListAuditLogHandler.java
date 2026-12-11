package mx.uv.fei.securevault.core.protocol;


import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class ListAuditLogHandler implements ActionHandler {

    public static final int MAX_ROWS = 200;
    public static final String ENTRIES_FIELD = "entries";
    public static final String ID_FIELD = "id";
    public static final String TIMESTAMP_FIELD = "timestamp";
    public static final String USER_FIELD = "user";
    public static final String SOURCE_IP_FIELD = "sourceIp";
    public static final String ACTION_FIELD = "action";
    public static final String RESULT_FIELD = "result";
    public static final String DETAIL_FIELD = "detail";
    public static final String PREVIOUS_HASH_FIELD = "previousHash";
    public static final String CURRENT_HASH_FIELD = "currentHash";
    private static final String MISSING_SESSION_MESSAGE = "Audit log listing reached the handler without a session";
    private static final String READ_FAILED_MESSAGE = "Audit log could not be read";
    private static final String VIEW_NOT_RECORDED_MESSAGE = "Audit log view could not be recorded";

    private final AuditViewer viewer;
    private final AuditTrail auditTrail;

    public ListAuditLogHandler(AuditViewer viewer, AuditTrail auditTrail) {
        this.viewer = viewer;
        this.auditTrail = auditTrail;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        JsonArray entries = new JsonArray();
        recordView(context.getSourceIp(), session);
        for (AuditRow row : readRows()) {
            entries.add(toJson(row));
        }
        JsonObject payload = new JsonObject();
        payload.add(ENTRIES_FIELD, entries);

        return payload;
    }

    private void recordView(String sourceIp, SessionClaims session) throws RequestRejectedException {
        try {
            auditTrail.auditLogViewed(sourceIp, session, MAX_ROWS);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, VIEW_NOT_RECORDED_MESSAGE, e);
        }
    }

    private List<AuditRow> readRows() throws RequestRejectedException {
        List<AuditRow> rows;
        try {
            rows = viewer.latestRows(MAX_ROWS);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, READ_FAILED_MESSAGE, e);
        }

        return rows;
    }

    private static JsonObject toJson(AuditRow row) {
        JsonObject entry = new JsonObject();
        entry.addProperty(ID_FIELD, row.getId());
        entry.addProperty(TIMESTAMP_FIELD, OrderTimestamp.at(row.getTimestamp()).getValue());
        entry.addProperty(USER_FIELD, row.getUser().orElse(null));
        entry.addProperty(SOURCE_IP_FIELD, row.getSourceIp());
        entry.addProperty(ACTION_FIELD, row.getAction());
        entry.addProperty(RESULT_FIELD, row.getResult());
        entry.addProperty(DETAIL_FIELD, row.getDetail());
        entry.addProperty(PREVIOUS_HASH_FIELD, row.getPreviousHash());
        entry.addProperty(CURRENT_HASH_FIELD, row.getCurrentHash());

        return entry;
    }
}
