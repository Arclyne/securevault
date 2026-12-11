package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Base64;
import java.util.Collections;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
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

    private RequestHandler cappedHandler() throws Exception {
        return stubbedHandler(new RecordingAuditTrail(), SINGLE_NONCE_CAP);
    }

    private RequestHandler stubbedHandler(AuditTrail trail, int nonceCap) throws Exception {
        ProxyAuthenticator authenticator = new ProxyAuthenticator(TestProxySigner.keyId(),
                new MessageAuthenticator(TestProxySigner.key()));
        ReplayGuard replayGuard = new ReplayGuard(new MutableClock(Instant.ofEpochSecond(NOW)),
                MAX_CLOCK_SKEW_SECONDS, nonceCap);

        return new RequestHandler(authenticator, replayGuard, new RequestDispatcher(TestHandlers.complete()),
                new TraceIdGenerator(), trail);
    }

    private RequestHandler handlerWith(AuditTrail trail) throws Exception {
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(NOW));

        return RequestHandlerFactory.create(new TestAppConfigBuilder().build(), clock, trail);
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
