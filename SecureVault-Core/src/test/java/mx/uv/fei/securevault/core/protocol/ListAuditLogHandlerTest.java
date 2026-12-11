package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Collections;
import java.util.Optional;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class ListAuditLogHandlerTest {

    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final Instant ROW_TIMESTAMP = Instant.parse("2026-12-11T17:01:02.345Z");
    private static final String ROW_TIMESTAMP_TEXT = "2026-12-11T17:01:02.345Z";
    private static final String USER = "operador1";
    private static final long NEWEST_ID = 42L;
    private static final long OLDER_ID = 41L;
    private static final int TWO_ROWS = 2;
    private static final int FIRST = 0;
    private static final int SECOND = 1;

    private InMemoryAuditViewer viewer;
    private RecordingAuditTrail trail;
    private SessionClaims auditor;
    private RequestContext context;

    @BeforeEach
    public void createHandler() {
        viewer = new InMemoryAuditViewer();
        trail = new RecordingAuditTrail();
        auditor = TestSessions.auditorClaims(ISSUED_AT);
        context = new RequestContext(TestAuditRows.SOURCE_IP, auditor);
        viewer.addRow(NEWEST_ID, ROW_TIMESTAMP, Optional.of(USER));
        viewer.addRow(OLDER_ID, ROW_TIMESTAMP, Optional.empty());
    }

    @Test
    public void handle_TwoRows_ReturnsBothEntries() throws Exception {
        assertEquals(TWO_ROWS, entries().size());
    }

    @Test
    public void handle_AnyRequest_AsksForTheMaximumRows() throws Exception {
        handler().handle(new JsonObject(), context);

        assertEquals(Collections.singletonList(ListAuditLogHandler.MAX_ROWS), viewer.getRequestedLimits());
    }

    @Test
    public void handle_TwoRows_KeepsViewerOrder() throws Exception {
        assertEquals(NEWEST_ID, firstEntry().get(ListAuditLogHandler.ID_FIELD).getAsLong());
    }

    @Test
    public void handle_AnyRow_FormatsTimestamp() throws Exception {
        assertEquals(ROW_TIMESTAMP_TEXT, firstEntry().get(ListAuditLogHandler.TIMESTAMP_FIELD).getAsString());
    }

    @Test
    public void handle_RowWithUser_ReturnsUser() throws Exception {
        assertEquals(USER, firstEntry().get(ListAuditLogHandler.USER_FIELD).getAsString());
    }

    @Test
    public void handle_RowWithoutUser_ReturnsNullUser() throws Exception {
        assertTrue(entries().get(SECOND).getAsJsonObject().get(ListAuditLogHandler.USER_FIELD).isJsonNull());
    }

    @Test
    public void handle_AnyRow_ReturnsPreviousHash() throws Exception {
        assertEquals(TestAuditRows.PREVIOUS_HASH,
                firstEntry().get(ListAuditLogHandler.PREVIOUS_HASH_FIELD).getAsString());
    }

    @Test
    public void handle_AnyRow_ReturnsCurrentHash() throws Exception {
        assertEquals(TestAuditRows.CURRENT_HASH,
                firstEntry().get(ListAuditLogHandler.CURRENT_HASH_FIELD).getAsString());
    }

    @Test
    public void handle_AnyRow_ReturnsAction() throws Exception {
        assertEquals(TestAuditRows.ACTION, firstEntry().get(ListAuditLogHandler.ACTION_FIELD).getAsString());
    }

    @Test
    public void handle_AnyRequest_RecordsTheViewer() throws Exception {
        handler().handle(new JsonObject(), context);

        assertEquals(Collections.singletonList(auditor), trail.getAuditLogViewers());
    }

    @Test
    public void handle_UnavailableViewer_RejectsAsInternal() {
        viewer.breakStorage();

        assertEquals(ErrorCategory.INTERNAL, categoryOf(handler()));
    }

    @Test
    public void handle_FailingAuditTrail_RejectsAsInternal() {
        assertEquals(ErrorCategory.INTERNAL, categoryOf(new ListAuditLogHandler(viewer, new FailingAuditTrail())));
    }

    @Test
    public void handle_FailingAuditTrail_ReadsNothing() {
        attempt(new ListAuditLogHandler(viewer, new FailingAuditTrail()));

        assertEquals(Collections.emptyList(), viewer.getRequestedLimits());
    }

    @Test
    public void handle_UnavailableViewer_KeepsRecordedView() {
        viewer.breakStorage();
        attempt(handler());

        assertEquals(Collections.singletonList(auditor), trail.getAuditLogViewers());
    }

    @Test
    public void handle_AnyRequest_RecordsMaximumRows() throws Exception {
        handler().handle(new JsonObject(), context);

        assertEquals(Collections.singletonList(ListAuditLogHandler.MAX_ROWS), trail.getViewLimits());
    }

    @Test
    public void handle_AnyRequest_RecordsSourceIp() throws Exception {
        handler().handle(new JsonObject(), context);

        assertEquals(Collections.singletonList(TestAuditRows.SOURCE_IP), trail.getSourceIps());
    }

    @Test
    public void handle_EmptyLog_ReturnsNoEntries() throws Exception {
        JsonArray empty = new ListAuditLogHandler(new InMemoryAuditViewer(), trail).handle(new JsonObject(), context)
                .getAsJsonArray(ListAuditLogHandler.ENTRIES_FIELD);

        assertEquals(new JsonArray(), empty);
    }

    @Test
    public void handle_AnyRow_ReturnsSourceIp() throws Exception {
        assertEquals(TestAuditRows.SOURCE_IP, firstEntry().get(ListAuditLogHandler.SOURCE_IP_FIELD).getAsString());
    }

    @Test
    public void handle_AnyRow_ReturnsResult() throws Exception {
        assertEquals(TestAuditRows.RESULT, firstEntry().get(ListAuditLogHandler.RESULT_FIELD).getAsString());
    }

    @Test
    public void handle_AnyRow_ReturnsDetail() throws Exception {
        assertEquals(TestAuditRows.DETAIL, firstEntry().get(ListAuditLogHandler.DETAIL_FIELD).getAsString());
    }

    @Test
    public void handle_MissingSession_RejectsAsInternal() {
        context = new RequestContext(TestAuditRows.SOURCE_IP);

        assertEquals(ErrorCategory.INTERNAL, categoryOf(handler()));
    }

    private ListAuditLogHandler handler() {
        return new ListAuditLogHandler(viewer, trail);
    }

    private JsonArray entries() throws Exception {
        return handler().handle(new JsonObject(), context).getAsJsonArray(ListAuditLogHandler.ENTRIES_FIELD);
    }

    private JsonObject firstEntry() throws Exception {
        return entries().get(FIRST).getAsJsonObject();
    }

    private ErrorCategory categoryOf(ListAuditLogHandler target) {
        return assertThrows(RequestRejectedException.class,
                () -> target.handle(new JsonObject(), context)).getCategory();
    }

    private void attempt(ListAuditLogHandler target) {
        try {
            target.handle(new JsonObject(), context);
        } catch (RequestRejectedException e) {
            trail.requestRejected(TestAuditRows.SOURCE_IP, e.getCategory(), TestAuditRows.DETAIL);
        }
    }
}
