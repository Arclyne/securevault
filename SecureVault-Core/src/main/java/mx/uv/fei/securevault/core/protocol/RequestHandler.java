package mx.uv.fei.securevault.core.protocol;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class RequestHandler {

    private static final Logger log = LoggerFactory.getLogger(RequestHandler.class);

    private final EnvelopeParser envelopeParser = new EnvelopeParser();
    private final ActionParser actionParser = new ActionParser();
    private final ResponseFactory responseFactory = new ResponseFactory();
    private final ProxyAuthenticator proxyAuthenticator;
    private final ReplayGuard replayGuard;
    private final RequestDispatcher requestDispatcher;
    private final TraceIdGenerator traceIdGenerator;

    public RequestHandler(ProxyAuthenticator proxyAuthenticator, ReplayGuard replayGuard,
                          RequestDispatcher requestDispatcher, TraceIdGenerator traceIdGenerator) {
        this.proxyAuthenticator = proxyAuthenticator;
        this.replayGuard = replayGuard;
        this.requestDispatcher = requestDispatcher;
        this.traceIdGenerator = traceIdGenerator;
    }

    public RequestOutcome handle(String requestLine) {
        RequestOutcome outcome;
        try {
            outcome = RequestOutcome.keepConnection(process(requestLine));
        } catch (RequestRejectedException e) {
            outcome = reject(e);
        }

        return outcome;
    }

    public RequestOutcome rejectInvalidFrame(String detail) {
        return RequestOutcome.closeConnection(buildRejection(ErrorCategory.INVALID_INPUT, detail));
    }

    private String process(String requestLine) throws RequestRejectedException {
        ProxyEnvelope envelope = envelopeParser.parse(requestLine);
        proxyAuthenticator.authenticate(envelope);
        replayGuard.check(envelope);
        ActionRequest actionRequest = actionParser.parse(envelope.getBody());

        return responseFactory.success(requestDispatcher.dispatch(actionRequest));
    }

    private RequestOutcome reject(RequestRejectedException rejection) {
        String responseLine = buildRejection(rejection.getCategory(), rejection.getMessage());
        RequestOutcome outcome = RequestOutcome.keepConnection(responseLine);
        if (rejection.getCategory() == ErrorCategory.INTEGRITY) {
            outcome = RequestOutcome.closeConnection(responseLine);
        }

        return outcome;
    }

    private String buildRejection(ErrorCategory category, String detail) {
        String traceId = traceIdGenerator.next();
        log.warn("[{}] {} ({})", traceId, detail, category);

        return responseFactory.error(category, traceId);
    }
}
