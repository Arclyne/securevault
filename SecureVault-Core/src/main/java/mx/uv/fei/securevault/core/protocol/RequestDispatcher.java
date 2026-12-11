package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

import com.google.gson.JsonObject;


public final class RequestDispatcher {

    private static final String MISSING_HANDLER_MESSAGE = "No handler registered for action: ";

    private final Map<Action, ActionHandler> handlers;

    public RequestDispatcher(EnumMap<Action, ActionHandler> handlers) {
        this.handlers = new EnumMap<>(handlers);
    }

    public JsonObject dispatch(ActionRequest request) throws RequestRejectedException {
        ActionHandler handler = Optional.ofNullable(handlers.get(request.getAction()))
                .orElseThrow(() -> new RequestRejectedException(ErrorCategory.INVALID_INPUT,
                        MISSING_HANDLER_MESSAGE + request.getAction()));

        return handler.handle(request.getContent());
    }
}
