package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.EnumMap;
import java.util.Optional;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;


public class RequestDispatcherTest {

    private final ActionRequest pingRequest = new ActionRequest(Action.PING, new JsonObject());

    @Test
    public void dispatch_RegisteredAction_ReturnsHandlerPayload() throws Exception {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        RequestDispatcher dispatcher = new RequestDispatcher(handlers);

        JsonObject payload = dispatcher.dispatch(pingRequest);

        assertEquals(PingHandler.PONG_MESSAGE, payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void dispatch_ActionWithoutHandler_RejectsAsInvalidInput() {
        RequestDispatcher dispatcher = new RequestDispatcher(new EnumMap<>(Action.class));

        Optional<ErrorCategory> category = rejectionCategory(dispatcher);

        assertEquals(Optional.of(ErrorCategory.INVALID_INPUT), category);
    }

    @Test
    public void dispatch_HandlerAddedAfterConstruction_IsIgnored() {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        RequestDispatcher dispatcher = new RequestDispatcher(handlers);
        handlers.put(Action.PING, new PingHandler());

        Optional<ErrorCategory> category = rejectionCategory(dispatcher);

        assertEquals(Optional.of(ErrorCategory.INVALID_INPUT), category);
    }

    private Optional<ErrorCategory> rejectionCategory(RequestDispatcher dispatcher) {
        Optional<ErrorCategory> category = Optional.empty();
        try {
            dispatcher.dispatch(pingRequest);
        } catch (RequestRejectedException e) {
            category = Optional.of(e.getCategory());
        }

        return category;
    }
}
