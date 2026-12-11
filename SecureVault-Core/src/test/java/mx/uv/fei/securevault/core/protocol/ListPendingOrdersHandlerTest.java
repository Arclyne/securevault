package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Collections;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class ListPendingOrdersHandlerTest {

    private static final String SOURCE_IP = "192.168.10.30";
    private static final String OTHER_FOLIO = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final int TWO_ORDERS = 2;
    private static final int NO_ORDERS = 0;
    private static final int ONE_ORDER = 1;

    private FakeOrderCatalog catalog;
    private RecordingAuditTrail trail;
    private ListPendingOrdersHandler handler;
    private RequestContext context;

    @BeforeEach
    public void createHandler() {
        catalog = new FakeOrderCatalog();
        trail = new RecordingAuditTrail();
        handler = new ListPendingOrdersHandler(catalog, trail, new TraceIdGenerator());
        context = new RequestContext(SOURCE_IP, TestSessions.authorizerClaims(ISSUED_AT));
    }

    @Test
    public void handle_OnePendingOrder_ListsFolio() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));

        assertEquals(TestOrders.FOLIO, firstOrder().get(CreateOrderParser.FOLIO_FIELD).getAsString());
    }

    @Test
    public void handle_OnePendingOrder_ListsRequester() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));

        assertEquals(TestOrders.REQUESTER, firstOrder().get(ListPendingOrdersHandler.REQUESTER_FIELD).getAsString());
    }

    @Test
    public void handle_OnePendingOrder_ListsAmount() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));

        assertEquals(Amount.of(TestOrders.AMOUNT).getValue(),
                firstOrder().get(CreateOrderParser.AMOUNT_FIELD).getAsString());
    }

    @Test
    public void handle_OnePendingOrder_ListsCreatedAt() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));

        assertEquals(TestOrders.CREATED_AT, firstOrder().get(ListPendingOrdersHandler.CREATED_AT_FIELD).getAsString());
    }

    @Test
    public void handle_TwoPendingOrders_ListsBoth() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));
        catalog.addPending(TestOrders.summary(OTHER_FOLIO));

        assertEquals(TWO_ORDERS, ordersOf(handler.handle(new JsonObject(), context)).size());
    }

    @Test
    public void handle_NoPendingOrders_ReturnsEmptyList() throws Exception {
        assertEquals(NO_ORDERS, ordersOf(handler.handle(new JsonObject(), context)).size());
    }

    @Test
    public void handle_SkippedOrder_ListsTheRest() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        assertEquals(ONE_ORDER, ordersOf(handler.handle(new JsonObject(), context)).size());
    }

    @Test
    public void handle_SkippedOrder_CountsIt() throws Exception {
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        assertEquals(ONE_ORDER, skippedOf(handler.handle(new JsonObject(), context)));
    }

    @Test
    public void handle_NothingSkipped_CountsZero() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));

        assertEquals(NO_ORDERS, skippedOf(handler.handle(new JsonObject(), context)));
    }

    @Test
    public void handle_SkippedOrder_AuditsFolio() throws Exception {
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        handler.handle(new JsonObject(), context);

        assertEquals(OTHER_FOLIO, trail.getTamperings().get(0).getFolio());
    }

    @Test
    public void handle_SkippedOrder_AuditsTampering() throws Exception {
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        handler.handle(new JsonObject(), context);

        assertEquals(OrderTampering.UNREADABLE_FIELD, trail.getTamperings().get(0).getTampering());
    }

    @Test
    public void handle_SkippedOrder_AuditsAuthorizer() throws Exception {
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        handler.handle(new JsonObject(), context);

        assertEquals(TestSessions.AUTHORIZER.getUsername(), trail.getTamperings().get(0).getViewer());
    }

    @Test
    public void handle_SkippedOrder_AuditsSourceIp() throws Exception {
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        handler.handle(new JsonObject(), context);

        assertEquals(Collections.singletonList(SOURCE_IP), trail.getSourceIps());
    }

    @Test
    public void handle_TwoSkippedOrders_AuditsBoth() throws Exception {
        catalog.skip(new OrderTamperedException(TestOrders.FOLIO, OrderTampering.INVALID_VALUE));
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));

        handler.handle(new JsonObject(), context);

        assertEquals(TWO_ORDERS, trail.getTamperings().size());
    }

    @Test
    public void handle_NothingSkipped_AuditsNothing() throws Exception {
        catalog.addPending(TestOrders.summary(TestOrders.FOLIO));

        handler.handle(new JsonObject(), context);

        assertTrue(trail.getTamperings().isEmpty());
    }

    @Test
    public void handle_SkippedOrderNotAudited_ThrowsInternal() {
        catalog.skip(new OrderTamperedException(OTHER_FOLIO, OrderTampering.UNREADABLE_FIELD));
        handler = new ListPendingOrdersHandler(catalog, new FailingAuditTrail(), new TraceIdGenerator());

        assertEquals(ErrorCategory.INTERNAL, rejection().getCategory());
    }

    @Test
    public void handle_DatabaseDown_ThrowsInternal() {
        catalog.breakDatabase();

        assertEquals(ErrorCategory.INTERNAL, rejection().getCategory());
    }

    @Test
    public void handle_WithoutSession_ThrowsInternal() {
        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> handler.handle(new JsonObject(), new RequestContext(SOURCE_IP)));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    private JsonObject firstOrder() throws Exception {
        return ordersOf(handler.handle(new JsonObject(), context)).get(0).getAsJsonObject();
    }

    private static JsonArray ordersOf(JsonObject payload) {
        return payload.getAsJsonArray(ListPendingOrdersHandler.ORDERS_FIELD);
    }

    private RequestRejectedException rejection() {
        return assertThrows(RequestRejectedException.class, () -> handler.handle(new JsonObject(), context));
    }

    private static int skippedOf(JsonObject payload) {
        return payload.get(ListPendingOrdersHandler.SKIPPED_FIELD).getAsInt();
    }
}
