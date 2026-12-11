package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.core.config.TestAppConfigBuilder;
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
        requestHandler = RequestHandlerFactory.create(new TestAppConfigBuilder().build(), Clock.systemUTC());
    }

    @Test
    public void handle_SignedPing_ReturnsOkStatus() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(TestProxySigner.lineFor(TestProxySigner.PING_BODY)));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_SignedPing_ReturnsPongMessage() throws Exception {
        JsonObject response = responseOf(requestHandler.handle(TestProxySigner.lineFor(TestProxySigner.PING_BODY)));

        assertEquals(PingHandler.PONG_MESSAGE, response.get(ResponseFactory.MESSAGE_FIELD).getAsString());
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
    public void handle_ReplayedLine_ReturnsIntegrityCode() throws Exception {
        String line = TestProxySigner.lineFor(TestProxySigner.PING_BODY);
        requestHandler.handle(line);

        JsonObject response = responseOf(requestHandler.handle(line));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    @Test
    public void handle_ReplayedLine_ClosesConnection() throws Exception {
        String line = TestProxySigner.lineFor(TestProxySigner.PING_BODY);
        requestHandler.handle(line);

        RequestOutcome outcome = requestHandler.handle(line);

        assertFalse(outcome.isConnectionKept());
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
