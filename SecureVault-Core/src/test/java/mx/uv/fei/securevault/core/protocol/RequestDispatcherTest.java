package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.EnumMap;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;


public class RequestDispatcherTest {

    private static final RequestContext CONTEXT = new RequestContext("127.0.0.1");

    private final ActionRequest pingRequest = new ActionRequest(Action.PING, new JsonObject());

    @Test
    public void dispatch_RegisteredAction_ReturnsHandlerPayload() throws Exception {
        RequestDispatcher dispatcher = new RequestDispatcher(completeHandlers());

        JsonObject payload = dispatcher.dispatch(pingRequest, CONTEXT);

        assertEquals(PingHandler.PONG_MESSAGE, payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void constructor_ActionWithoutHandler_ThrowsIllegalArgumentException() {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);

        assertThrows(IllegalArgumentException.class, () -> new RequestDispatcher(handlers));
    }

    @Test
    public void dispatch_HandlerRemovedAfterConstruction_StillDispatches() throws Exception {
        EnumMap<Action, ActionHandler> handlers = completeHandlers();
        RequestDispatcher dispatcher = new RequestDispatcher(handlers);
        handlers.clear();

        JsonObject payload = dispatcher.dispatch(pingRequest, CONTEXT);

        assertEquals(PingHandler.PONG_MESSAGE, payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    private EnumMap<Action, ActionHandler> completeHandlers() {
        return TestHandlers.complete();
    }
}
