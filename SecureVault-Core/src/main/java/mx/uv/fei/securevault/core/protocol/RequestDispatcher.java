package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Map;

import com.google.gson.JsonObject;


public final class RequestDispatcher {

    private final Map<Action, ActionHandler> handlers;

    public RequestDispatcher(EnumMap<Action, ActionHandler> handlers) {
        this.handlers = new EnumMap<>(handlers);
    }

    public JsonObject dispatch(Action action, String body) throws RequestRejectedException {
        ActionHandler handler = handlers.get(action);
        if (handler == null) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, "Acción sin manejador: " + action);
        }

        return handler.handle(body);
    }
}
