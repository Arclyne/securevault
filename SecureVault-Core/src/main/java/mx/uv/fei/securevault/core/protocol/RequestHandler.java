package mx.uv.fei.securevault.core.protocol;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class RequestHandler {

    private static final Logger log = LoggerFactory.getLogger(RequestHandler.class);
    private static final String REJECTION_LOG = "[{}] {} ({})";
    private static final String AUDIT_FAILURE_LOG = "[{}] Rejection could not be audited, closing connection";

    private final EnvelopeParser envelopeParser = new EnvelopeParser();
    private final ActionParser actionParser = new ActionParser();
    private final ResponseFactory responseFactory = new ResponseFactory();
    private final ProxyAuthenticator proxyAuthenticator;
    private final ReplayGuard replayGuard;
    private final SessionGate sessionGate;
    private final RequestDispatcher requestDispatcher;
    private final TraceIdGenerator traceIdGenerator;
    private final AuditTrail auditTrail;

    public RequestHandler(ProxyAuthenticator proxyAuthenticator, ReplayGuard replayGuard, SessionGate sessionGate,
                          RequestDispatcher requestDispatcher, TraceIdGenerator traceIdGenerator,
                          AuditTrail auditTrail) {
        this.proxyAuthenticator = proxyAuthenticator;
        this.replayGuard = replayGuard;
        this.sessionGate = sessionGate;
        this.requestDispatcher = requestDispatcher;
        this.traceIdGenerator = traceIdGenerator;
        this.auditTrail = auditTrail;
    }

    public RequestOutcome handle(String requestLine, String sourceIp) {
        RequestOutcome outcome;
        try {
            outcome = RequestOutcome.keepConnection(process(requestLine, sourceIp));
        } catch (RequestRejectedException e) {
            outcome = reject(e, sourceIp);
        }

        return outcome;
    }

    public RequestOutcome rejectInvalidFrame(String detail, String sourceIp) {
        return rejectFrame(new RequestRejectedException(ErrorCategory.INVALID_INPUT, detail), sourceIp);
    }

    public RequestOutcome rejectBusyFrame(String detail, String sourceIp) {
        return rejectFrame(new RequestRejectedException(ErrorCategory.INTERNAL, detail), sourceIp);
    }

    private RequestOutcome rejectFrame(RequestRejectedException rejection, String sourceIp) {
        RequestOutcome outcome = reject(rejection, sourceIp);

        return RequestOutcome.closeConnection(outcome.getResponseLine());
    }

    private String process(String requestLine, String sourceIp) throws RequestRejectedException {
        ProxyEnvelope envelope = envelopeParser.parse(requestLine);
        proxyAuthenticator.authenticate(envelope);
        replayGuard.check(envelope);
        ActionRequest actionRequest = actionParser.parse(envelope.getBody());
        RequestContext context = sessionGate.admit(actionRequest, actionRequest.getAction().getAccess(), sourceIp);

        return responseFactory.success(requestDispatcher.dispatch(actionRequest, context));
    }

    private RequestOutcome reject(RequestRejectedException rejection, String sourceIp) {
        String traceId = traceIdGenerator.next();
        ErrorCategory category = rejection.getCategory();
        log.warn(REJECTION_LOG, traceId, rejection.getMessage(), category);
        RequestOutcome outcome;
        try {
            rejection.recordIn(auditTrail, sourceIp, traceId);
            outcome = outcomeFor(category, responseFactory.error(category, traceId));
        } catch (AuditFailureException e) {
            log.error(AUDIT_FAILURE_LOG, traceId, e);
            outcome = RequestOutcome.closeConnection(responseFactory.error(ErrorCategory.INTERNAL, traceId));
        }

        return outcome;
    }

    private RequestOutcome outcomeFor(ErrorCategory category, String responseLine) {
        RequestOutcome outcome = RequestOutcome.keepConnection(responseLine);
        if (category == ErrorCategory.INTEGRITY) {
            outcome = RequestOutcome.closeConnection(responseLine);
        }

        return outcome;
    }
}
