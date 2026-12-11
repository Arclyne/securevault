package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Optional;

import com.google.gson.JsonObject;


final class TestHandlers {

    private TestHandlers() {
    }

    static EnumMap<Action, ActionHandler> complete() {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        handlers.put(Action.LOGOUT, (request, context) -> new JsonObject());
        handlers.put(Action.LOGIN, (request, context) -> {
            throw new LoginRejectedException(new LoginFailure(LoginFailureReason.UNKNOWN_USER, Optional.empty()));
        });

        return handlers;
    }
}
