package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Map;

import com.google.gson.JsonObject;


public final class RequestDispatcher {

    private static final String MISSING_HANDLER_MESSAGE = "No handler registered for action: ";

    private final Map<Action, ActionHandler> handlers;

    public RequestDispatcher(EnumMap<Action, ActionHandler> handlers) {
        for (Action action : Action.values()) {
            if (!handlers.containsKey(action)) {
                throw new IllegalArgumentException(MISSING_HANDLER_MESSAGE + action);
            }
        }
        this.handlers = new EnumMap<>(handlers);
    }

    public JsonObject dispatch(ActionRequest request, RequestContext context) throws RequestRejectedException {
        return handlers.get(request.getAction()).handle(request.getContent(), context);
    }
}
