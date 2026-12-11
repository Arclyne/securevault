package mx.uv.fei.securevault.core.protocol;


import java.time.Clock;
import java.util.EnumMap;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.order.OrderDecider;
import mx.uv.fei.securevault.core.order.OrderIntake;
import mx.uv.fei.securevault.core.order.OrderIntegrityAuditor;
import mx.uv.fei.securevault.core.order.OrderReader;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import mx.uv.fei.securevault.core.session.RevokedTokenRepository;
import mx.uv.fei.securevault.core.session.SessionAuthenticator;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.LoginService;
import mx.uv.fei.securevault.core.user.SecondFactor;
import mx.uv.fei.securevault.core.user.TotpConfirmation;
import mx.uv.fei.securevault.core.user.UserRepository;


public final class RequestHandlerFactory {

    private RequestHandlerFactory() {
    }

    public static RequestHandler create(AppConfig config, Clock clock, AuditServices audit) {
        AuditTrail auditTrail = audit.getTrail();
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
        FieldCipher cipher = new FieldCipher(config.getDataKey());
        handlers.put(Action.LOGIN, new LoginHandler(loginServiceFor(users, cipher, clock), tokenCodec, auditTrail));
        handlers.put(Action.LOGOUT, new LogoutHandler(revocations, auditTrail));
        SignatureVerifier verifier = new SignatureVerifier();
        handlers.put(Action.CREATE_ORDER, new CreateOrderHandler(clock, new OrderIntake(cipher, verifier), auditTrail));
        OrderReader orders = new OrderReader(connectionFactory, cipher, verifier);
        TraceIdGenerator traceIdGenerator = new TraceIdGenerator();
        handlers.put(Action.LIST_PENDING_ORDERS, new ListPendingOrdersHandler(orders, auditTrail, traceIdGenerator));
        handlers.put(Action.GET_ORDER, new GetOrderHandler(orders));
        DecisionConfirmationStep confirmationStep = new DecisionConfirmationStep(
                new TotpConfirmation(users, new SecondFactor(cipher, new TotpVerifier()), clock), revocations);
        handlers.put(Action.DECIDE_ORDER, new DecideOrderHandler(clock, new OrderDecider(connectionFactory, cipher,
                verifier), confirmationStep, auditTrail));
        handlers.put(Action.LIST_AUDIT_LOG, new ListAuditLogHandler(audit.getViewer(), auditTrail));
        handlers.put(Action.VERIFY_INTEGRITY, new VerifyIntegrityHandler(audit.getChecker(),
                new OrderIntegrityAuditor(connectionFactory, cipher, verifier),
                new CorruptOrderRecorder(auditTrail, traceIdGenerator)));

        return new RequestHandler(proxyAuthenticator, replayGuard, sessionGate, new RequestDispatcher(handlers),
                traceIdGenerator, auditTrail);
    }

    private static LoginService loginServiceFor(UserRepository users, FieldCipher cipher, Clock clock) {
        PasswordHasher hasher = new PasswordHasher(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES,
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);
        SecondFactor secondFactor = new SecondFactor(cipher, new TotpVerifier());

        return new LoginService(users, hasher, secondFactor, clock);
    }
}
