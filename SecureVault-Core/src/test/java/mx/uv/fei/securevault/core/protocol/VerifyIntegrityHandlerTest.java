package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Collections;
import java.util.Optional;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.OrderVerdict;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class VerifyIntegrityHandlerTest {

    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final String ALTERED_STATUS = "ENTRY_ALTERED";
    private static final long BROKEN_ENTRY_ID = 12L;
    private static final boolean NOT_RECORDED = false;
    private static final long FIRST_ORDER_ID = 1L;
    private static final long SECOND_ORDER_ID = 2L;
    private static final String SECOND_FOLIO = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private static final int ONE_CORRUPT = 1;
    private static final int NONE_RECORDED = 0;
    private static final int FIRST = 0;

    private FixedIntegrityChecker checker;
    private FixedOrderIntegrity orders;
    private RecordingAuditTrail trail;
    private SessionClaims auditor;
    private RequestContext context;

    @BeforeEach
    public void createHandler() {
        checker = new FixedIntegrityChecker();
        orders = new FixedOrderIntegrity();
        trail = new RecordingAuditTrail();
        auditor = TestSessions.auditorClaims(ISSUED_AT);
        context = new RequestContext(TestAuditRows.SOURCE_IP, auditor);
    }

    @Test
    public void handle_IntactChain_ReturnsIntactStatus() throws Exception {
        JsonObject chain = chain();

        assertEquals(FixedIntegrityChecker.INTACT_STATUS, chain.get(VerifyIntegrityHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_IntactChain_ReturnsConsistent() throws Exception {
        JsonObject chain = chain();

        assertTrue(chain.get(VerifyIntegrityHandler.CONSISTENT_FIELD).getAsBoolean());
    }

    @Test
    public void handle_IntactChain_ReturnsNullBrokenEntry() throws Exception {
        JsonObject chain = chain();

        assertTrue(chain.get(VerifyIntegrityHandler.BROKEN_ENTRY_FIELD).isJsonNull());
    }

    @Test
    public void handle_AlteredChain_ReturnsInconsistent() throws Exception {
        checker.reportWith(new ChainReport(ALTERED_STATUS, false, Optional.of(BROKEN_ENTRY_ID), NOT_RECORDED));
        JsonObject chain = chain();

        assertFalse(chain.get(VerifyIntegrityHandler.CONSISTENT_FIELD).getAsBoolean());
    }

    @Test
    public void handle_UnrecordedCheck_ReturnsNotRecorded() throws Exception {
        checker.reportWith(new ChainReport(ALTERED_STATUS, false, Optional.of(BROKEN_ENTRY_ID), NOT_RECORDED));
        JsonObject chain = chain();

        assertFalse(chain.get(VerifyIntegrityHandler.RECORDED_FIELD).getAsBoolean());
    }

    @Test
    public void handle_AlteredChain_ReturnsBrokenEntry() throws Exception {
        checker.reportWith(new ChainReport(ALTERED_STATUS, false, Optional.of(BROKEN_ENTRY_ID), NOT_RECORDED));
        JsonObject chain = chain();

        assertEquals(BROKEN_ENTRY_ID, chain.get(VerifyIntegrityHandler.BROKEN_ENTRY_FIELD).getAsLong());
    }

    @Test
    public void handle_AnyRequest_ChecksAsTheAuditor() throws Exception {
        chain();

        assertEquals(Collections.singletonList(auditor), checker.getCheckers());
    }

    @Test
    public void handle_UnavailableChecker_RejectsAsInternal() {
        checker.breakStorage();

        assertEquals(ErrorCategory.INTERNAL, categoryOf(context));
    }

    @Test
    public void handle_MissingSession_RejectsAsInternal() {
        assertEquals(ErrorCategory.INTERNAL, categoryOf(new RequestContext(TestAuditRows.SOURCE_IP)));
    }

    @Test
    public void handle_OneCorruptOrder_CountsIt() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
        orders.add(OrderVerdict.correct(SECOND_ORDER_ID, SECOND_FOLIO));
        JsonObject payload = handler().handle(new JsonObject(), context);

        assertEquals(ONE_CORRUPT, payload.get(VerifyIntegrityHandler.CORRUPT_ORDERS_FIELD).getAsInt());
    }

    @Test
    public void handle_CorruptOrder_ReturnsCorruptVerdict() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
        JsonObject order = firstOrder();

        assertEquals(OrderVerdictJson.CORRUPT_VERDICT, order.get(OrderVerdictJson.VERDICT_FIELD).getAsString());
    }

    @Test
    public void handle_CorruptOrder_ReturnsReason() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
        JsonObject order = firstOrder();

        assertEquals(OrderTampering.DOCUMENT_HASH_MISMATCH.name(),
                order.get(OrderVerdictJson.REASON_FIELD).getAsString());
    }

    @Test
    public void handle_CorrectOrder_ReturnsCorrectVerdict() throws Exception {
        orders.add(OrderVerdict.correct(FIRST_ORDER_ID, TestOrders.FOLIO));
        JsonObject order = firstOrder();

        assertEquals(OrderVerdictJson.CORRECT_VERDICT, order.get(OrderVerdictJson.VERDICT_FIELD).getAsString());
    }

    @Test
    public void handle_CorrectOrder_ReturnsNullReason() throws Exception {
        orders.add(OrderVerdict.correct(FIRST_ORDER_ID, TestOrders.FOLIO));
        JsonObject order = firstOrder();

        assertTrue(order.get(OrderVerdictJson.REASON_FIELD).isJsonNull());
    }

    @Test
    public void handle_UnreadableOrder_ReturnsNullFolio() throws Exception {
        orders.add(OrderVerdict.unreadable(FIRST_ORDER_ID));
        JsonObject order = firstOrder();

        assertTrue(order.get(CreateOrderParser.FOLIO_FIELD).isJsonNull());
    }

    @Test
    public void handle_CorruptOrder_RecordsTampering() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
        handler().handle(new JsonObject(), context);

        assertEquals(TestOrders.FOLIO, trail.getTamperings().get(FIRST).getFolio());
    }

    @Test
    public void handle_UnreadableOrder_RecordsOrderId() throws Exception {
        orders.add(OrderVerdict.unreadable(FIRST_ORDER_ID));
        handler().handle(new JsonObject(), context);

        assertEquals(CorruptOrderRecorder.ORDER_ID_PREFIX + FIRST_ORDER_ID,
                trail.getTamperings().get(FIRST).getFolio());
    }

    @Test
    public void handle_CorruptOrderThatCannotBeRecorded_StillCountsIt() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
        VerifyIntegrityHandler unaudited = new VerifyIntegrityHandler(checker, orders,
                new CorruptOrderRecorder(new FailingAuditTrail(), new TraceIdGenerator()));
        JsonObject payload = unaudited.handle(new JsonObject(), context);

        assertEquals(ONE_CORRUPT, payload.get(VerifyIntegrityHandler.CORRUPT_ORDERS_FIELD).getAsInt());
    }

    @Test
    public void handle_CorruptOrderThatCannotBeRecorded_ReportsNoneRecorded() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));
        VerifyIntegrityHandler unaudited = new VerifyIntegrityHandler(checker, orders,
                new CorruptOrderRecorder(new FailingAuditTrail(), new TraceIdGenerator()));

        JsonObject payload = unaudited.handle(new JsonObject(), context);

        assertEquals(NONE_RECORDED, payload.get(VerifyIntegrityHandler.RECORDED_ORDERS_FIELD).getAsInt());
    }

    @Test
    public void handle_CorruptOrder_ReportsItRecorded() throws Exception {
        orders.add(OrderVerdict.corrupt(FIRST_ORDER_ID, TestOrders.FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH));

        JsonObject payload = handler().handle(new JsonObject(), context);

        assertEquals(ONE_CORRUPT, payload.get(VerifyIntegrityHandler.RECORDED_ORDERS_FIELD).getAsInt());
    }

    @Test
    public void handle_UnavailableOrders_RejectsAsInternal() {
        orders.breakStorage();

        assertEquals(ErrorCategory.INTERNAL, categoryOf(context));
    }

    private VerifyIntegrityHandler handler() {
        return new VerifyIntegrityHandler(checker, orders, new CorruptOrderRecorder(trail, new TraceIdGenerator()));
    }

    private JsonObject firstOrder() throws Exception {
        return handler().handle(new JsonObject(), context).getAsJsonArray(VerifyIntegrityHandler.ORDERS_FIELD)
                .get(FIRST).getAsJsonObject();
    }

    private JsonObject chain() throws Exception {
        return handler().handle(new JsonObject(), context).getAsJsonObject(VerifyIntegrityHandler.CHAIN_FIELD);
    }

    private ErrorCategory categoryOf(RequestContext target) {
        VerifyIntegrityHandler handler = handler();

        return assertThrows(RequestRejectedException.class,
                () -> handler.handle(new JsonObject(), target)).getCategory();
    }
}
