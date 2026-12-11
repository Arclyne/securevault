package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumMap;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.TestHashers;
import mx.uv.fei.securevault.core.security.TestTotp;
import mx.uv.fei.securevault.core.session.InMemoryRevocationStore;
import mx.uv.fei.securevault.core.session.SessionAuthenticator;
import mx.uv.fei.securevault.core.session.SessionProblem;
import mx.uv.fei.securevault.core.session.TestSessions;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.AccountSummary;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import mx.uv.fei.securevault.core.user.LoginService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class RequestHandlerTest {

    private static final long NOW = 1765420000L;
    private static final long MAX_CLOCK_SKEW_SECONDS = 30L;
    private static final int SINGLE_NONCE_CAP = 1;
    private static final String FIRST_NONCE = "a1b2c3d4-0000-4000-8000-000000000001";
    private static final String SECOND_NONCE = "a1b2c3d4-0000-4000-8000-000000000002";
    private static final String UNSIGNED_PING = "{\"action\":\"PING\"}";
    private static final String UNKNOWN_ACTION_BODY = "{\"action\":\"DELETE_ALL\"}";
    private static final String FRAME_DETAIL = "Line exceeds the maximum";
    private static final String EIGHT_HEX_DIGITS = "^[0-9A-F]{8}$";
    private static final byte[] FORGED_SIGNATURE = new byte[32];
    private static final String SOURCE_IP = "192.168.10.20";
    private static final String LOGIN_BODY = "{\"action\":\"LOGIN\",\"username\":\"nadie\",\"password\":\"x\"}";
    private static final int LARGE_NONCE_CAP = 10;
    private static final String LOGOUT_BODY = "{\"action\":\"LOGOUT\"}";
    private static final String FORGED_TOKEN_LOGOUT_BODY = "{\"action\":\"LOGOUT\",\"token\":\"a.b.c\"}";
    private static final String THIRD_NONCE = "a1b2c3d4-0000-4000-8000-000000000003";
    private static final String CREATE_ORDER_BODY = "{\"action\":\"CREATE_ORDER\"}";

    private RequestHandler requestHandler;
    private RecordingAuditTrail auditTrail;

    @BeforeEach
    public void createHandler() throws Exception {
        auditTrail = new RecordingAuditTrail();
        requestHandler = handlerWith(auditTrail);
    }

    @Test
    public void handle_SignedPing_ReturnsOkStatus() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE),
                SOURCE_IP));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_ReturnsPongMessage() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE),
                SOURCE_IP));

        assertEquals(PingHandler.PONG_MESSAGE,
                response.getAsJsonObject(ResponseFactory.DATA_FIELD).get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_KeepsConnection() throws Exception {
        RequestOutcome outcome = requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE),
                SOURCE_IP);

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_UnsignedPing_ReturnsIntegrityCode() {
        JsonObject response = responseOf(requestHandler.handle(UNSIGNED_PING, SOURCE_IP));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_UnsignedPing_ClosesConnection() {
        RequestOutcome outcome = requestHandler.handle(UNSIGNED_PING, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_UnsignedPing_ReturnsTraceId() {
        JsonObject response = responseOf(requestHandler.handle(UNSIGNED_PING, SOURCE_IP));

        assertTrue(response.get(ResponseFactory.TRACE_ID_FIELD).getAsString().matches(EIGHT_HEX_DIGITS));
    }

    @Test
    public void handle_UnsignedPing_HidesCause() {
        JsonObject response = responseOf(requestHandler.handle(UNSIGNED_PING, SOURCE_IP));

        assertFalse(response.has(ResponseFactory.MESSAGE_FIELD));
    }

    @Test
    public void handle_SignedUnknownAction_ReturnsInvalidInputCode() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE),
                SOURCE_IP));

        assertEquals(ErrorCategory.INVALID_INPUT.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_SignedUnknownAction_KeepsConnection() throws Exception {
        RequestOutcome outcome = requestHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE),
                SOURCE_IP);

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_ReplayedLine_ReturnsIntegrityCode() throws Exception {
        String line = signedLine(TestProxySigner.PING_BODY, FIRST_NONCE);
        requestHandler.handle(line, SOURCE_IP);

        JsonObject response = responseOf(requestHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_ReplayedLine_ClosesConnection() throws Exception {
        String line = signedLine(TestProxySigner.PING_BODY, FIRST_NONCE);
        requestHandler.handle(line, SOURCE_IP);

        RequestOutcome outcome = requestHandler.handle(line, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_ForgedSignatureBeforeValidRequest_DoesNotSpendNonce() throws Exception {
        requestHandler.handle(forgedLine(FIRST_NONCE), SOURCE_IP);

        RequestOutcome outcome = requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE),
                SOURCE_IP);

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_NonceCapReached_ReturnsInternalCode() throws Exception {
        RequestHandler cappedHandler = cappedHandler();
        cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE), SOURCE_IP);

        JsonObject response = responseOf(cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, SECOND_NONCE),
                SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_NonceCapReached_KeepsConnection() throws Exception {
        RequestHandler cappedHandler = cappedHandler();
        cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE), SOURCE_IP);

        RequestOutcome outcome = cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, SECOND_NONCE),
                SOURCE_IP);

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void rejectInvalidFrame_AnyDetail_ClosesConnection() {
        RequestOutcome outcome = requestHandler.rejectInvalidFrame(FRAME_DETAIL, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void rejectBusyFrame_AnyDetail_ClosesConnection() {
        RequestOutcome outcome = requestHandler.rejectBusyFrame(FRAME_DETAIL, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void rejectBusyFrame_AnyDetail_ReturnsInternalCode() {
        JsonObject response = responseOf(requestHandler.rejectBusyFrame(FRAME_DETAIL, SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void rejectBusyFrame_AnyDetail_RecordsInternalRejection() {
        requestHandler.rejectBusyFrame(FRAME_DETAIL, SOURCE_IP);

        assertEquals(Collections.singletonList(ErrorCategory.INTERNAL), auditTrail.getCategories());
    }

    @Test
    public void handle_SignedPing_RecordsNothing() throws Exception {
        requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE), SOURCE_IP);

        assertEquals(Collections.emptyList(), auditTrail.getCategories());
    }

    @Test
    public void handle_UnsignedPing_RecordsIntegrityRejection() {
        requestHandler.handle(UNSIGNED_PING, SOURCE_IP);

        assertEquals(Collections.singletonList(ErrorCategory.INTEGRITY), auditTrail.getCategories());
    }

    @Test
    public void handle_UnsignedPing_RecordsSourceIp() {
        requestHandler.handle(UNSIGNED_PING, SOURCE_IP);

        assertEquals(Collections.singletonList(SOURCE_IP), auditTrail.getSourceIps());
    }

    @Test
    public void handle_SignedUnknownAction_RecordsInvalidInputRejection() throws Exception {
        requestHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE), SOURCE_IP);

        assertEquals(Collections.singletonList(ErrorCategory.INVALID_INPUT), auditTrail.getCategories());
    }

    @Test
    public void handle_ReplayedLine_RecordsOnlyTheReplay() throws Exception {
        String line = signedLine(TestProxySigner.PING_BODY, FIRST_NONCE);
        requestHandler.handle(line, SOURCE_IP);

        requestHandler.handle(line, SOURCE_IP);

        assertEquals(Collections.singletonList(ErrorCategory.INTEGRITY), auditTrail.getCategories());
    }

    @Test
    public void handle_AuditUnavailable_ReturnsInternalCode() throws Exception {
        RequestHandler unauditedHandler = handlerWith(new FailingAuditTrail());

        JsonObject response = responseOf(unauditedHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE),
                SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_AuditUnavailable_ClosesConnection() throws Exception {
        RequestHandler unauditedHandler = handlerWith(new FailingAuditTrail());

        RequestOutcome outcome = unauditedHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE), SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_AuditUnavailable_KeepsTraceId() throws Exception {
        RequestHandler unauditedHandler = handlerWith(new FailingAuditTrail());

        JsonObject response = responseOf(unauditedHandler.handle(UNSIGNED_PING, SOURCE_IP));

        assertTrue(response.get(ResponseFactory.TRACE_ID_FIELD).getAsString().matches(EIGHT_HEX_DIGITS));
    }

    @Test
    public void rejectInvalidFrame_AnyDetail_RecordsInvalidInputRejection() {
        requestHandler.rejectInvalidFrame(FRAME_DETAIL, SOURCE_IP);

        assertEquals(Collections.singletonList(ErrorCategory.INVALID_INPUT), auditTrail.getCategories());
    }

    @Test
    public void rejectInvalidFrame_AuditUnavailable_ReturnsInternalCode() throws Exception {
        RequestHandler unauditedHandler = handlerWith(new FailingAuditTrail());

        JsonObject response = responseOf(unauditedHandler.rejectInvalidFrame(FRAME_DETAIL, SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_RejectedLogin_ReturnsAuthenticationCode() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);

        JsonObject response = responseOf(stubbedHandler.handle(signedLine(LOGIN_BODY, FIRST_NONCE), SOURCE_IP));

        assertEquals(ErrorCategory.AUTHENTICATION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_RejectedLogin_KeepsConnection() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);

        RequestOutcome outcome = stubbedHandler.handle(signedLine(LOGIN_BODY, FIRST_NONCE), SOURCE_IP);

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_RejectedLogin_RecordsLoginFailure() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        RequestHandler stubbedHandler = stubbedHandler(trail, LARGE_NONCE_CAP);

        stubbedHandler.handle(signedLine(LOGIN_BODY, FIRST_NONCE), SOURCE_IP);

        assertEquals(1, trail.getFailedLogins().size());
    }

    @Test
    public void handle_RejectedLogin_SkipsGenericRejection() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        RequestHandler stubbedHandler = stubbedHandler(trail, LARGE_NONCE_CAP);

        stubbedHandler.handle(signedLine(LOGIN_BODY, FIRST_NONCE), SOURCE_IP);

        assertEquals(Collections.emptyList(), trail.getCategories());
    }

    @Test
    public void handle_LogoutWithoutToken_ReturnsAuthenticationCode() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(LOGOUT_BODY, FIRST_NONCE), SOURCE_IP));

        assertEquals(ErrorCategory.AUTHENTICATION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_LogoutWithoutToken_AuditsMissingSession() throws Exception {
        requestHandler.handle(signedLine(LOGOUT_BODY, FIRST_NONCE), SOURCE_IP);

        assertEquals(SessionProblem.MISSING, auditTrail.getSessionRejections().get(0).getFailure().getProblem());
    }

    @Test
    public void handle_LogoutWithForgedToken_ReturnsAuthenticationCode() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(FORGED_TOKEN_LOGOUT_BODY, FIRST_NONCE),
                SOURCE_IP));

        assertEquals(ErrorCategory.AUTHENTICATION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_LogoutWithValidToken_ReturnsOkStatus() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String body = logoutBodyWith(sessionCodec().issue(TestSessions.OPERATOR).getToken().getValue());

        JsonObject response = responseOf(stubbedHandler.handle(signedLine(body, FIRST_NONCE), SOURCE_IP));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_LoginThenLogout_ReturnsOkStatus() throws Exception {
        RequestHandler sessionHandler = sessionFlowHandler(new RecordingAuditTrail());
        String token = loggedInToken(sessionHandler);

        JsonObject response = responseOf(sessionHandler.handle(signedLine(logoutBodyWith(token), SECOND_NONCE),
                SOURCE_IP));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_TokenReusedAfterLogout_ReturnsAuthenticationCode() throws Exception {
        RequestHandler sessionHandler = sessionFlowHandler(new RecordingAuditTrail());
        String token = loggedInToken(sessionHandler);
        sessionHandler.handle(signedLine(logoutBodyWith(token), SECOND_NONCE), SOURCE_IP);

        JsonObject response = responseOf(sessionHandler.handle(signedLine(logoutBodyWith(token), THIRD_NONCE),
                SOURCE_IP));

        assertEquals(ErrorCategory.AUTHENTICATION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_TokenReusedAfterLogout_AuditsRevokedSession() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        RequestHandler sessionHandler = sessionFlowHandler(trail);
        String token = loggedInToken(sessionHandler);
        sessionHandler.handle(signedLine(logoutBodyWith(token), SECOND_NONCE), SOURCE_IP);

        sessionHandler.handle(signedLine(logoutBodyWith(token), THIRD_NONCE), SOURCE_IP);

        assertEquals(SessionProblem.REVOKED, trail.getSessionRejections().get(0).getFailure().getProblem());
    }

    @Test
    public void handle_CreateOrderWithAuthorizerToken_ReturnsPermissionCode() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String line = signedLine(createOrderBody(TestSessions.AUTHORIZER), FIRST_NONCE);

        JsonObject response = responseOf(stubbedHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.PERMISSION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_CreateOrderWithAuthorizerToken_AuditsDeniedAction() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        RequestHandler stubbedHandler = stubbedHandler(trail, LARGE_NONCE_CAP);

        stubbedHandler.handle(signedLine(createOrderBody(TestSessions.AUTHORIZER), FIRST_NONCE), SOURCE_IP);

        assertEquals(Action.CREATE_ORDER, trail.getPermissionDenials().get(0).getAction());
    }

    @Test
    public void handle_CreateOrderWithOperatorToken_ReachesHandler() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String body = createOrderBody(TestSessions.OPERATOR);

        JsonObject response = responseOf(stubbedHandler.handle(signedLine(body, FIRST_NONCE), SOURCE_IP));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_OrderWithInvalidSignature_ReturnsIntegrityCode() throws Exception {
        RequestHandler refusingHandler = orderRefusingHandler(new RecordingAuditTrail(),
                OrderRefusal.INVALID_SIGNATURE);
        String line = signedLine(createOrderBody(TestSessions.OPERATOR), FIRST_NONCE);

        JsonObject response = responseOf(refusingHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_OrderWithInvalidSignature_ClosesConnection() throws Exception {
        RequestHandler refusingHandler = orderRefusingHandler(new RecordingAuditTrail(),
                OrderRefusal.INVALID_SIGNATURE);
        String line = signedLine(createOrderBody(TestSessions.OPERATOR), FIRST_NONCE);

        RequestOutcome outcome = refusingHandler.handle(line, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_OrderWithoutPublicKey_ReturnsInternalCode() throws Exception {
        RequestHandler refusingHandler = orderRefusingHandler(new RecordingAuditTrail(),
                OrderRefusal.PUBLIC_KEY_UNAVAILABLE);
        String line = signedLine(createOrderBody(TestSessions.OPERATOR), FIRST_NONCE);

        JsonObject response = responseOf(refusingHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_GetOrderWithOperatorToken_ReturnsPermissionCode() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.OPERATOR), FIRST_NONCE);

        JsonObject response = responseOf(stubbedHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.PERMISSION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_ListPendingOrdersWithOperatorToken_ReturnsPermissionCode() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String line = signedLine(actionBody(Action.LIST_PENDING_ORDERS, TestSessions.OPERATOR), FIRST_NONCE);

        JsonObject response = responseOf(stubbedHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.PERMISSION.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_ListPendingOrdersWithAuthorizerToken_ReachesHandler() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String line = signedLine(actionBody(Action.LIST_PENDING_ORDERS, TestSessions.AUTHORIZER), FIRST_NONCE);

        JsonObject response = responseOf(stubbedHandler.handle(line, SOURCE_IP));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_GetOrderWithAuthorizerToken_ReachesHandler() throws Exception {
        RequestHandler stubbedHandler = stubbedHandler(new RecordingAuditTrail(), LARGE_NONCE_CAP);
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.AUTHORIZER), FIRST_NONCE);

        JsonObject response = responseOf(stubbedHandler.handle(line, SOURCE_IP));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_TamperedOrder_ClosesConnection() throws Exception {
        RequestHandler tamperedHandler = handlerWithActions(new RecordingAuditTrail(), LARGE_NONCE_CAP,
                TestHandlers.tamperedOrders());
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.AUTHORIZER), FIRST_NONCE);

        RequestOutcome outcome = tamperedHandler.handle(line, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_TamperedOrderNotAudited_ReturnsInternalCode() throws Exception {
        RequestHandler tamperedHandler = handlerWithActions(new FailingAuditTrail(), LARGE_NONCE_CAP,
                TestHandlers.tamperedOrders());
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.AUTHORIZER), FIRST_NONCE);

        JsonObject response = responseOf(tamperedHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_TamperedOrderNotAudited_ClosesConnection() throws Exception {
        RequestHandler tamperedHandler = handlerWithActions(new FailingAuditTrail(), LARGE_NONCE_CAP,
                TestHandlers.tamperedOrders());
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.AUTHORIZER), FIRST_NONCE);

        RequestOutcome outcome = tamperedHandler.handle(line, SOURCE_IP);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_TamperedOrder_ReturnsIntegrityCode() throws Exception {
        RequestHandler tamperedHandler = handlerWithActions(new RecordingAuditTrail(), LARGE_NONCE_CAP,
                TestHandlers.tamperedOrders());
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.AUTHORIZER), FIRST_NONCE);

        JsonObject response = responseOf(tamperedHandler.handle(line, SOURCE_IP));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_TamperedOrder_AuditsTampering() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        RequestHandler tamperedHandler = handlerWithActions(trail, LARGE_NONCE_CAP, TestHandlers.tamperedOrders());
        String line = signedLine(actionBody(Action.GET_ORDER, TestSessions.AUTHORIZER), FIRST_NONCE);

        tamperedHandler.handle(line, SOURCE_IP);

        assertEquals(OrderTampering.INVALID_SIGNATURE, trail.getTamperings().get(0).getTampering());
    }

    @Test
    public void handle_OrderWithoutPublicKey_AuditsOrderRejection() throws Exception {
        RecordingAuditTrail trail = new RecordingAuditTrail();
        RequestHandler refusingHandler = orderRefusingHandler(trail, OrderRefusal.PUBLIC_KEY_UNAVAILABLE);
        String line = signedLine(createOrderBody(TestSessions.OPERATOR), FIRST_NONCE);

        refusingHandler.handle(line, SOURCE_IP);

        assertEquals(OrderRefusal.PUBLIC_KEY_UNAVAILABLE, trail.getOrderRejections().get(0).getReason());
    }

    private static String actionBody(Action action, AccountSummary account) throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty(ActionParser.ACTION_FIELD, action.getProtocolValue());
        body.addProperty(CreateOrderParser.FOLIO_FIELD, TestOrders.FOLIO);
        body.addProperty(SessionGate.TOKEN_FIELD, sessionCodec().issue(account).getToken().getValue());

        return body.toString();
    }

    private static String createOrderBody(AccountSummary account) throws Exception {
        JsonObject body = JsonParser.parseString(CREATE_ORDER_BODY).getAsJsonObject();
        body.addProperty(SessionGate.TOKEN_FIELD, sessionCodec().issue(account).getToken().getValue());

        return body.toString();
    }

    private String loggedInToken(RequestHandler sessionHandler) throws Exception {
        JsonObject body = new JsonObject();
        body.addProperty(ActionParser.ACTION_FIELD, Action.LOGIN.getProtocolValue());
        body.addProperty(LoginHandler.USERNAME_FIELD, InMemoryCredentialStore.ACTIVE_USER);
        body.addProperty(LoginHandler.PASSWORD_FIELD, InMemoryCredentialStore.PASSWORD);
        body.addProperty(LoginHandler.TOTP_CODE_FIELD, TestTotp.codeAt(Instant.ofEpochSecond(NOW)));
        JsonObject response = responseOf(sessionHandler.handle(signedLine(body.toString(), FIRST_NONCE), SOURCE_IP));

        return response.getAsJsonObject(ResponseFactory.DATA_FIELD).get(SessionGate.TOKEN_FIELD).getAsString();
    }

    private RequestHandler sessionFlowHandler(AuditTrail trail) throws Exception {
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(NOW));
        InMemoryCredentialStore accounts = new InMemoryCredentialStore();
        InMemoryRevocationStore revocations = new InMemoryRevocationStore();
        TokenCodec codec = TestSessions.codec(clock);
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        handlers.put(Action.LOGIN, new LoginHandler(new LoginService(accounts, TestHashers.standard(),
                TestTotp.secondFactor(), clock), codec, trail));
        handlers.put(Action.LOGOUT, new LogoutHandler(revocations, trail));
        handlers.put(Action.CREATE_ORDER, (request, context) -> new JsonObject());
        handlers.put(Action.LIST_PENDING_ORDERS, (request, context) -> new JsonObject());
        handlers.put(Action.GET_ORDER, (request, context) -> new JsonObject());
        handlers.put(Action.DECIDE_ORDER, (request, context) -> new JsonObject());
        handlers.put(Action.LIST_AUDIT_LOG, (request, context) -> new JsonObject());
        handlers.put(Action.VERIFY_INTEGRITY, (request, context) -> new JsonObject());
        SessionGate sessionGate = new SessionGate(new SessionAuthenticator(codec, revocations, accounts));

        return new RequestHandler(new ProxyAuthenticator(TestProxySigner.keyId(),
                new MessageAuthenticator(TestProxySigner.key())),
                new ReplayGuard(clock, MAX_CLOCK_SKEW_SECONDS, LARGE_NONCE_CAP), sessionGate,
                new RequestDispatcher(handlers), new TraceIdGenerator(), trail);
    }

    private static String logoutBodyWith(String token) {
        JsonObject body = new JsonObject();
        body.addProperty(ActionParser.ACTION_FIELD, Action.LOGOUT.getProtocolValue());
        body.addProperty(SessionGate.TOKEN_FIELD, token);

        return body.toString();
    }

    private static TokenCodec sessionCodec() {
        return TestSessions.codec(new MutableClock(Instant.ofEpochSecond(NOW)));
    }

    private RequestHandler cappedHandler() throws Exception {
        return stubbedHandler(new RecordingAuditTrail(), SINGLE_NONCE_CAP);
    }

    private RequestHandler stubbedHandler(AuditTrail trail, int nonceCap) throws Exception {
        return handlerWithActions(trail, nonceCap, TestHandlers.complete());
    }

    private RequestHandler orderRefusingHandler(AuditTrail trail, OrderRefusal reason) throws Exception {
        return handlerWithActions(trail, LARGE_NONCE_CAP, TestHandlers.refusingOrders(reason));
    }

    private RequestHandler handlerWithActions(AuditTrail trail, int nonceCap, EnumMap<Action, ActionHandler> handlers)
            throws Exception {
        ProxyAuthenticator authenticator = new ProxyAuthenticator(TestProxySigner.keyId(),
                new MessageAuthenticator(TestProxySigner.key()));
        ReplayGuard replayGuard = new ReplayGuard(new MutableClock(Instant.ofEpochSecond(NOW)),
                MAX_CLOCK_SKEW_SECONDS, nonceCap);

        SessionGate sessionGate = new SessionGate(new SessionAuthenticator(sessionCodec(),
                new InMemoryRevocationStore(), new InMemoryCredentialStore()));

        return new RequestHandler(authenticator, replayGuard, sessionGate,
                new RequestDispatcher(handlers), new TraceIdGenerator(), trail);
    }

    private RequestHandler handlerWith(AuditTrail trail) throws Exception {
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(NOW));

        return RequestHandlerFactory.create(new TestAppConfigBuilder().build(), clock,
                new AuditServices(trail, new InMemoryAuditViewer(), new FixedIntegrityChecker()));
    }

    private String signedLine(String body, String nonce) throws Exception {
        return TestProxySigner.lineFor(body, NOW, nonce);
    }

    private String forgedLine(String nonce) {
        ProxyEnvelope forged = new ProxyEnvelope(TestProxySigner.KEY_ID, NOW, nonce, TestProxySigner.PING_BODY,
                Base64.getEncoder().encodeToString(FORGED_SIGNATURE));

        return TestProxySigner.toLine(forged);
    }

    private JsonObject responseOf(RequestOutcome outcome) {
        return JsonParser.parseString(outcome.getResponseLine()).getAsJsonObject();
    }
}
