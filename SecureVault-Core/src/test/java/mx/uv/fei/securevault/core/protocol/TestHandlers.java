package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Optional;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;


final class TestHandlers {

    private TestHandlers() {
    }

    static EnumMap<Action, ActionHandler> complete() {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        handlers.put(Action.LOGOUT, (request, context) -> new JsonObject());
        handlers.put(Action.CREATE_ORDER, (request, context) -> new JsonObject());
        handlers.put(Action.LOGIN, (request, context) -> {
            throw new LoginRejectedException(new LoginFailure(LoginFailureReason.UNKNOWN_USER, Optional.empty()));
        });

        return handlers;
    }

    static EnumMap<Action, ActionHandler> refusingOrders(OrderRefusal reason) {
        EnumMap<Action, ActionHandler> handlers = complete();
        handlers.put(Action.CREATE_ORDER, (request, context) -> {
            throw new OrderRejectedException(new OrderRejection(Username.of(InMemoryCredentialStore.ACTIVE_USER),
                    Folio.of(TestOrders.FOLIO), reason));
        });

        return handlers;
    }
}
