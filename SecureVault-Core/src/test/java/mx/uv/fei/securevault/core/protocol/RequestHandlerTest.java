package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class RequestHandlerTest {

    private static final String UNSIGNED_PING = "{\"action\":\"PING\"}";
    private static final String UNKNOWN_ACTION_BODY = "{\"action\":\"DELETE_ALL\"}";
    private static final String FRAME_DETAIL = "La línea supera el máximo";
    private static final String EIGHT_HEX_DIGITS = "^[0-9A-F]{8}$";

    private RequestHandler requestHandler;

    @BeforeEach
    public void createHandler() throws Exception {
        ProxyAuthenticator authenticator = new ProxyAuthenticator(TestProxySigner.keyId(),
                new MessageAuthenticator(TestProxySigner.key()));
        requestHandler = new RequestHandler(authenticator, new TraceIdGenerator());
    }

    @Test
    public void handle_SignedPing_ReturnsOkStatus() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(TestProxySigner.lineFor(TestProxySigner.PING_BODY)));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_ReturnsPongMessage() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(TestProxySigner.lineFor(TestProxySigner.PING_BODY)));

        assertEquals(RequestHandler.PONG_MESSAGE, response.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_KeepsConnection() throws Exception {
        RequestOutcome outcome = requestHandler.handle(TestProxySigner.lineFor(TestProxySigner.PING_BODY));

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
        JsonObject response = responseOf(requestHandler.handle(TestProxySigner.lineFor(UNKNOWN_ACTION_BODY)));

        assertEquals(ErrorCategory.INVALID_INPUT.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_SignedUnknownAction_KeepsConnection() throws Exception {
        RequestOutcome outcome = requestHandler.handle(TestProxySigner.lineFor(UNKNOWN_ACTION_BODY));

        assertTrue(outcome.isConnectionKept());
    }

    @Test
    public void rejectInvalidFrame_AnyDetail_ClosesConnection() {
        RequestOutcome outcome = requestHandler.rejectInvalidFrame(FRAME_DETAIL);

        assertFalse(outcome.isConnectionKept());
    }

    private JsonObject responseOf(RequestOutcome outcome) {
        return JsonParser.parseString(outcome.getResponseLine()).getAsJsonObject();
    }
}
