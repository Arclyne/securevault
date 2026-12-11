package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;


public class PingHandlerTest {

    @Test
    public void handle_PingBody_ReturnsPongMessage() {
        JsonObject payload = new PingHandler().handle(TestProxySigner.PING_BODY);

        assertEquals(PingHandler.PONG_MESSAGE, payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }
}
