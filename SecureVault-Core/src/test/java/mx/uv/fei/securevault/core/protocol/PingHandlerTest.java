package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;


public class PingHandlerTest {

    private static final RequestContext CONTEXT = new RequestContext("127.0.0.1");

    @Test
    public void handle_PingBody_ReturnsPongMessage() {
        JsonObject payload = new PingHandler().handle(new JsonObject(), CONTEXT);

        assertEquals(PingHandler.PONG_MESSAGE, payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }
}
