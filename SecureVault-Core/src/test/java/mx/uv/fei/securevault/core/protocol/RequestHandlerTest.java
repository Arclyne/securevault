package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


public class RequestHandlerTest {

    private static final String PING_REQUEST = "{\"action\":\"PING\"}";
    private static final String UNKNOWN_ACTION_REQUEST = "{\"action\":\"DELETE_ALL\"}";
    private static final String LOWERCASE_PING_REQUEST = "{\"action\":\"ping\"}";
    private static final String MISSING_ACTION_REQUEST = "{\"other\":\"PING\"}";
    private static final String NUMERIC_ACTION_REQUEST = "{\"action\":1}";
    private static final String ARRAY_REQUEST = "[\"PING\"]";
    private static final String MALFORMED_REQUEST = "{\"action\":";
    private static final String PLAIN_TEXT_REQUEST = "PING";

    private final RequestHandler requestHandler = new RequestHandler();

    @Test
    public void handle_PingAction_ReturnsOkStatus() {
        JsonObject response = handle(PING_REQUEST);

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_PingAction_ReturnsPongMessage() {
        JsonObject response = handle(PING_REQUEST);

        assertEquals(RequestHandler.PONG_MESSAGE, response.get(RequestHandler.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_UnknownAction_ReturnsErrorStatus() {
        JsonObject response = handle(UNKNOWN_ACTION_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_UnknownAction_ReturnsGenericMessage() {
        JsonObject response = handle(UNKNOWN_ACTION_REQUEST);

        assertEquals(RequestHandler.INVALID_REQUEST_MESSAGE, response.get(RequestHandler.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_LowercaseAction_ReturnsErrorStatus() {
        JsonObject response = handle(LOWERCASE_PING_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_MissingAction_ReturnsErrorStatus() {
        JsonObject response = handle(MISSING_ACTION_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_NumericAction_ReturnsErrorStatus() {
        JsonObject response = handle(NUMERIC_ACTION_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_JsonArray_ReturnsErrorStatus() {
        JsonObject response = handle(ARRAY_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_MalformedJson_ReturnsErrorStatus() {
        JsonObject response = handle(MALFORMED_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_PlainText_ReturnsErrorStatus() {
        JsonObject response = handle(PLAIN_TEXT_REQUEST);

        assertEquals(ResponseStatus.ERROR.getProtocolValue(), response.get(RequestHandler.STATUS_FIELD).getAsString());
    }

    private JsonObject handle(String request) {
        return JsonParser.parseString(requestHandler.handle(request)).getAsJsonObject();
    }
}
