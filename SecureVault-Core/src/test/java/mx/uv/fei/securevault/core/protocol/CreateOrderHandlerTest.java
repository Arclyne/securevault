package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Optional;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.order.OrderIntake;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionProblem;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class CreateOrderHandlerTest {

    private static final Instant CREATED_AT = OrderTimestamp.of(TestOrders.CREATED_AT).getInstant();
    private static final String SOURCE_IP = "192.168.10.20";
    private static final String INVALID_AMOUNT = "0";
    private static final Instant THREE_DAYS_LATER = CREATED_AT.plus(Duration.ofDays(3));
    private static final String OTHER_CREATED_AT = "2030-01-01T00:00:00.000Z";

    private MutableClock clock;
    private RecordingAuditTrail trail;
    private CreateOrderHandler handler;
    private RequestContext context;
    private JsonObject request;

    @BeforeEach
    public void createHandler() {
        clock = new MutableClock(CREATED_AT);
        trail = new RecordingAuditTrail();
        handler = handlerWith(trail);
        context = new RequestContext(SOURCE_IP, TestSessions.operatorClaims(CREATED_AT));
        request = TestOrderRequests.fixedVector();
    }

    @Test
    public void handle_ValidOrder_ReturnsOrderCreated() throws Exception {
        JsonObject payload = handler.handle(request, context);

        assertEquals(CreateOrderHandler.ORDER_CREATED_MESSAGE,
                payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_ValidOrder_ReturnsFolio() throws Exception {
        JsonObject payload = handler.handle(request, context);

        assertEquals(TestOrders.FOLIO, payload.get(CreateOrderParser.FOLIO_FIELD).getAsString());
    }

    @Test
    public void handle_ValidOrder_StoresIt() throws Exception {
        handler.handle(request, context);

        assertEquals(Collections.singletonList(Folio.of(TestOrders.FOLIO)), trail.getStoredOrders());
    }

    @Test
    public void handle_ValidOrder_StoresClockTime() throws Exception {
        clock.setInstant(THREE_DAYS_LATER);

        handler.handle(request, context);

        assertEquals(OrderTimestamp.at(THREE_DAYS_LATER).getValue(), trail.getStoredCreatedAts().get(0).getValue());
    }

    @Test
    public void handle_RequestWithCreatedAt_IgnoresIt() throws Exception {
        request.addProperty(ListPendingOrdersHandler.CREATED_AT_FIELD, OTHER_CREATED_AT);

        handler.handle(request, context);

        assertEquals(TestOrders.CREATED_AT, trail.getStoredCreatedAts().get(0).getValue());
    }

    @Test
    public void handle_InvalidAmount_StoresNothing() {
        request.addProperty(CreateOrderParser.AMOUNT_FIELD, INVALID_AMOUNT);
        attempt();

        assertTrue(trail.getStoredOrders().isEmpty());
    }

    @Test
    public void handle_WithoutSession_ThrowsInternal() {
        context = new RequestContext(SOURCE_IP);

        assertEquals(ErrorCategory.INTERNAL, rejectionOf(handler).getCategory());
    }

    @Test
    public void handle_InvalidSignature_ThrowsIntegrity() {
        trail.refuseOrders(OrderRefusal.INVALID_SIGNATURE);

        assertEquals(ErrorCategory.INTEGRITY, rejectionOf(handler).getCategory());
    }

    @Test
    public void handle_InvalidSignature_KeepsFolio() {
        trail.refuseOrders(OrderRefusal.INVALID_SIGNATURE);

        assertEquals(Folio.of(TestOrders.FOLIO), orderRejectionOf(handler).getFolio());
    }

    @Test
    public void handle_DuplicateFolio_ThrowsInvalidInput() {
        trail.refuseOrders(OrderRefusal.DUPLICATE_FOLIO);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(handler).getCategory());
    }

    @Test
    public void handle_PublicKeyUnavailable_ThrowsInternal() {
        trail.refuseOrders(OrderRefusal.PUBLIC_KEY_UNAVAILABLE);

        assertEquals(ErrorCategory.INTERNAL, rejectionOf(handler).getCategory());
    }

    @Test
    public void handle_SessionRevoked_ReportsRevokedSession() {
        trail.refuseOrders(OrderRefusal.SESSION_REVOKED);

        assertEquals(SessionProblem.REVOKED, sessionRejectionOf(handler).getFailure().getProblem());
    }

    @Test
    public void handle_AccountChanged_ReportsChangedAccount() {
        trail.refuseOrders(OrderRefusal.ACCOUNT_CHANGED);

        assertEquals(SessionProblem.ACCOUNT_CHANGED, sessionRejectionOf(handler).getFailure().getProblem());
    }

    @Test
    public void handle_AccountChanged_NamesCreateOrder() {
        trail.refuseOrders(OrderRefusal.ACCOUNT_CHANGED);

        assertEquals(Action.CREATE_ORDER, sessionRejectionOf(handler).getAction());
    }

    @Test
    public void handle_AuditUnavailable_ThrowsInternal() {
        assertEquals(ErrorCategory.INTERNAL, rejectionOf(handlerWith(new FailingAuditTrail())).getCategory());
    }

    private CreateOrderHandler handlerWith(AuditTrail auditTrail) {
        return new CreateOrderHandler(clock, new OrderIntake(new FieldCipher(TestSecretKeys.dataKey()),
                new SignatureVerifier()), auditTrail);
    }

    private Optional<RequestRejectedException> attempt() {
        Optional<RequestRejectedException> rejection = Optional.empty();
        try {
            handler.handle(request, context);
        } catch (RequestRejectedException e) {
            rejection = Optional.of(e);
        }

        return rejection;
    }

    private RequestRejectedException rejectionOf(CreateOrderHandler target) {
        return assertThrows(RequestRejectedException.class, () -> target.handle(request, context));
    }

    private OrderRejection orderRejectionOf(CreateOrderHandler target) {
        return assertThrows(OrderRejectedException.class, () -> target.handle(request, context)).getRejection();
    }

    private SessionRejection sessionRejectionOf(CreateOrderHandler target) {
        return assertThrows(SessionRejectedException.class, () -> target.handle(request, context)).getRejection();
    }
}
