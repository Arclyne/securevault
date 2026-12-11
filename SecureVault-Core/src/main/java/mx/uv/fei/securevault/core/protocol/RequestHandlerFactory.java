package mx.uv.fei.securevault.core.protocol;


import java.time.Clock;
import java.util.EnumMap;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import mx.uv.fei.securevault.core.user.LoginService;
import mx.uv.fei.securevault.core.user.SecondFactor;
import mx.uv.fei.securevault.core.user.UserRepository;


public final class RequestHandlerFactory {

    private RequestHandlerFactory() {
    }

    public static RequestHandler create(AppConfig config, Clock clock, AuditTrail auditTrail) {
        ProxyAuthenticator proxyAuthenticator = new ProxyAuthenticator(config.getProxyAccessKeyId(),
                new MessageAuthenticator(config.getProxyKey()));
        ReplayGuard replayGuard = new ReplayGuard(clock, config.getProxyMaxClockSkewSeconds(),
                ReplayGuard.DEFAULT_MAX_REMEMBERED_NONCES);

        return new RequestHandler(proxyAuthenticator, replayGuard,
                new RequestDispatcher(registerHandlers(config, clock, auditTrail)),
                new TraceIdGenerator(), auditTrail);
    }

    private static LoginService loginServiceFor(AppConfig config, Clock clock) {
        PasswordHasher hasher = new PasswordHasher(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES,
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);

        SecondFactor secondFactor = new SecondFactor(new FieldCipher(config.getDataKey()), new TotpVerifier());

        return new LoginService(new UserRepository(new DatabaseConnectionFactory(config)), hasher, secondFactor,
                clock);
    }

    private static EnumMap<Action, ActionHandler> registerHandlers(AppConfig config, Clock clock,
                                                                   AuditTrail auditTrail) {
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        handlers.put(Action.LOGIN, new LoginHandler(loginServiceFor(config, clock), auditTrail));

        return handlers;
    }
}
