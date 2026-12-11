package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class ActionParserTest {

    private static final String UNKNOWN_ACTION_BODY = "{\"action\":\"DELETE_ALL\"}";
    private static final String MISSING_ACTION_BODY = "{\"other\":\"PING\"}";
    private static final String NUMERIC_ACTION_BODY = "{\"action\":1}";
    private static final String ARRAY_BODY = "[\"PING\"]";
    private static final String MALFORMED_BODY = "{\"action\":";

    private final ActionParser parser = new ActionParser();

    @Test
    public void parse_PingBody_ReturnsPing() throws Exception {
        Action action = parser.parse(TestProxySigner.PING_BODY).getAction();

        assertEquals(Action.PING, action);
    }

    @Test
    public void parse_UnknownAction_ThrowsRequestRejectedException() {
        assertThrows(RequestRejectedException.class, () -> parser.parse(UNKNOWN_ACTION_BODY));
    }

    @Test
    public void parse_MissingAction_ThrowsRequestRejectedException() {
        assertThrows(RequestRejectedException.class, () -> parser.parse(MISSING_ACTION_BODY));
    }

    @Test
    public void parse_NumericAction_ThrowsRequestRejectedException() {
        assertThrows(RequestRejectedException.class, () -> parser.parse(NUMERIC_ACTION_BODY));
    }

    @Test
    public void parse_ArrayBody_ThrowsRequestRejectedException() {
        assertThrows(RequestRejectedException.class, () -> parser.parse(ARRAY_BODY));
    }

    @Test
    public void parse_MalformedBody_ThrowsRequestRejectedException() {
        assertThrows(RequestRejectedException.class, () -> parser.parse(MALFORMED_BODY));
    }
}
