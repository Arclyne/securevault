package mx.uv.fei.securevault.core.protocol;


import java.time.Clock;
import java.util.EnumMap;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;


public final class RequestHandlerFactory {

    private RequestHandlerFactory() {
    }

    public static RequestHandler create(AppConfig config, Clock clock, AuditTrail auditTrail) {
        ProxyAuthenticator proxyAuthenticator = new ProxyAuthenticator(config.getProxyAccessKeyId(),
                new MessageAuthenticator(config.getProxyKey()));
        ReplayGuard replayGuard = new ReplayGuard(clock, config.getProxyMaxClockSkewSeconds(),
                ReplayGuard.DEFAULT_MAX_REMEMBERED_NONCES);

        return new RequestHandler(proxyAuthenticator, replayGuard, new RequestDispatcher(registerHandlers()),
                new TraceIdGenerator(), auditTrail);
    }

    private static EnumMap<Action, ActionHandler> registerHandlers() {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());

        return handlers;
    }
}
