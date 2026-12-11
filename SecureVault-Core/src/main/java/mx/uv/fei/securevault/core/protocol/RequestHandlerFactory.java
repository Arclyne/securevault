package mx.uv.fei.securevault.core.protocol;


import java.time.Clock;
import java.util.EnumMap;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import mx.uv.fei.securevault.core.session.RevokedTokenRepository;
import mx.uv.fei.securevault.core.session.SessionAuthenticator;
import mx.uv.fei.securevault.core.session.TokenCodec;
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
        DatabaseConnectionFactory connectionFactory = new DatabaseConnectionFactory(config);
        UserRepository users = new UserRepository(connectionFactory);
        RevokedTokenRepository revocations = new RevokedTokenRepository(connectionFactory);
        TokenCodec tokenCodec = new TokenCodec(config.getTokenKey(), clock);
        SessionGate sessionGate = new SessionGate(new SessionAuthenticator(tokenCodec, revocations, users));
        EnumMap<Action, ActionHandler> handlers = new EnumMap<>(Action.class);
        handlers.put(Action.PING, new PingHandler());
        handlers.put(Action.LOGIN, new LoginHandler(loginServiceFor(config, users, clock), tokenCodec, auditTrail));
        handlers.put(Action.LOGOUT, new LogoutHandler(revocations, auditTrail));

        return new RequestHandler(proxyAuthenticator, replayGuard, sessionGate, new RequestDispatcher(handlers),
                new TraceIdGenerator(), auditTrail);
    }

    private static LoginService loginServiceFor(AppConfig config, UserRepository users, Clock clock) {
        PasswordHasher hasher = new PasswordHasher(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES,
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);
        SecondFactor secondFactor = new SecondFactor(new FieldCipher(config.getDataKey()), new TotpVerifier());

        return new LoginService(users, hasher, secondFactor, clock);
    }
}
