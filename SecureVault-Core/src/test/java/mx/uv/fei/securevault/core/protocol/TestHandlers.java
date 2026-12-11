package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Optional;

import mx.uv.fei.securevault.core.user.LoginOutcome;


final class TestHandlers {

    private TestHandlers() {
    }

    static EnumMap<Action, ActionHandler> complete() {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        handlers.put(Action.LOGIN, (request, context) -> {
            throw new LoginRejectedException(new LoginFailure(LoginOutcome.UNKNOWN_USER, Optional.empty()));
        });

        return handlers;
    }
}
