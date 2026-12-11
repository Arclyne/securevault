package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Base64;
import java.util.EnumMap;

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

    private RequestHandler requestHandler;

    @BeforeEach
    public void createHandler() throws Exception {
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(NOW));
        requestHandler = RequestHandlerFactory.create(new TestAppConfigBuilder().build(), clock);
    }

    @Test
    public void handle_SignedPing_ReturnsOkStatus() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE)));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_ReturnsPongMessage() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE)));

        assertEquals(PingHandler.PONG_MESSAGE,
                response.getAsJsonObject(ResponseFactory.DATA_FIELD).get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_KeepsConnection() throws Exception {
        RequestOutcome outcome = requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE));

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_UnsignedPing_ReturnsIntegrityCode() {
        JsonObject response = responseOf(requestHandler.handle(UNSIGNED_PING));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_UnsignedPing_ClosesConnection() {
        RequestOutcome outcome = requestHandler.handle(UNSIGNED_PING);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_UnsignedPing_ReturnsTraceId() {
        JsonObject response = responseOf(requestHandler.handle(UNSIGNED_PING));

        assertTrue(response.get(ResponseFactory.TRACE_ID_FIELD).getAsString().matches(EIGHT_HEX_DIGITS));
    }

    @Test
    public void handle_UnsignedPing_HidesCause() {
        JsonObject response = responseOf(requestHandler.handle(UNSIGNED_PING));

        assertFalse(response.has(ResponseFactory.MESSAGE_FIELD));
    }

    @Test
    public void handle_SignedUnknownAction_ReturnsInvalidInputCode() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE)));

        assertEquals(ErrorCategory.INVALID_INPUT.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_SignedUnknownAction_KeepsConnection() throws Exception {
        RequestOutcome outcome = requestHandler.handle(signedLine(UNKNOWN_ACTION_BODY, FIRST_NONCE));

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_ReplayedLine_ReturnsIntegrityCode() throws Exception {
        String line = signedLine(TestProxySigner.PING_BODY, FIRST_NONCE);
        requestHandler.handle(line);

        JsonObject response = responseOf(requestHandler.handle(line));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_ReplayedLine_ClosesConnection() throws Exception {
        String line = signedLine(TestProxySigner.PING_BODY, FIRST_NONCE);
        requestHandler.handle(line);

        RequestOutcome outcome = requestHandler.handle(line);

        assertFalse(outcome.isConnectionKept());
    }

    @Test
    public void handle_ForgedSignatureBeforeValidRequest_DoesNotSpendNonce() throws Exception {
        requestHandler.handle(forgedLine(FIRST_NONCE));

        RequestOutcome outcome = requestHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE));

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void handle_NonceCapReached_ReturnsInternalCode() throws Exception {
        RequestHandler cappedHandler = cappedHandler();
        cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE));

        JsonObject response = responseOf(cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, SECOND_NONCE)));

        assertEquals(ErrorCategory.INTERNAL.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_NonceCapReached_KeepsConnection() throws Exception {
        RequestHandler cappedHandler = cappedHandler();
        cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, FIRST_NONCE));

        RequestOutcome outcome = cappedHandler.handle(signedLine(TestProxySigner.PING_BODY, SECOND_NONCE));

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void rejectInvalidFrame_AnyDetail_ClosesConnection() {
        RequestOutcome outcome = requestHandler.rejectInvalidFrame(FRAME_DETAIL);

        assertFalse(outcome.isConnectionKept());
    }

    private RequestHandler cappedHandler() throws Exception {
        ProxyAuthenticator authenticator = new ProxyAuthenticator(TestProxySigner.keyId(),
                new MessageAuthenticator(TestProxySigner.key()));
        ReplayGuard replayGuard = new ReplayGuard(new MutableClock(Instant.ofEpochSecond(NOW)),
                MAX_CLOCK_SKEW_SECONDS, SINGLE_NONCE_CAP);
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());

        return new RequestHandler(authenticator, replayGuard, new RequestDispatcher(handlers),
                new TraceIdGenerator());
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
