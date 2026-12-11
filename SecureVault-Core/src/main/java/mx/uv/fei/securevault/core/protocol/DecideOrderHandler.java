package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.order.DecisionTerms;
import mx.uv.fei.securevault.core.order.OrderDecider;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.SignedDecision;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class DecideOrderHandler implements ActionHandler {

    public static final String ORDER_DECIDED_MESSAGE = "ORDER_DECIDED";
    public static final Duration MAX_DECISION_SKEW = Duration.ofSeconds(120);
    public static final String OUT_OF_WINDOW_REASON = "DECISION_OUT_OF_WINDOW";
    private static final String MISSING_SESSION_MESSAGE = "Order decision reached the handler without a session";
    public static final String REVIEW_FAILED_REASON = "REVIEW_FAILED";
    public static final String STORAGE_FAILED_REASON = "STORAGE_FAILED";

    private final DecideOrderParser parser = new DecideOrderParser();
    private final Clock clock;
    private final OrderDecider decider;
    private final DecisionConfirmationStep confirmationStep;
    private final AuditTrail auditTrail;

    public DecideOrderHandler(Clock clock, OrderDecider decider, DecisionConfirmationStep confirmationStep,
                              AuditTrail auditTrail) {
        this.clock = clock;
        this.decider = decider;
        this.confirmationStep = confirmationStep;
        this.auditTrail = auditTrail;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        DecideOrderRequest parsed = parser.parse(request);
        SignedDecision decision = parsed.getDecision();
        requireWithinWindow(session, decision);
        review(session, decision);
        confirmationStep.confirm(session, decision, parsed.getTotpCode());
        store(context.getSourceIp(), session, decision);

        return responseFor(decision);
    }

    private void requireWithinWindow(SessionClaims session, SignedDecision decision) throws RequestRejectedException {
        Instant now = clock.instant();
        Instant decidedAt = decision.getTerms().getDecidedAt().getInstant();
        if (decidedAt.isBefore(now.minus(MAX_DECISION_SKEW)) || decidedAt.isAfter(now.plus(MAX_DECISION_SKEW))) {
            throw new DecisionRejectedException(ErrorCategory.INVALID_INPUT,
                    DecisionRejection.of(session, decision, OUT_OF_WINDOW_REASON));
        }
    }

    private void review(SessionClaims session, SignedDecision decision) throws RequestRejectedException {
        try {
            decider.review(decision, session);
        } catch (OrderRefusedException e) {
            throw DecisionRefusals.rejectionFor(e, session, decision);
        } catch (OrderTamperedException e) {
            throw new TamperedOrderException(session, e);
        } catch (SQLException | GeneralSecurityException | IllegalStateException e) {
            throw new DecisionRejectedException(ErrorCategory.INTERNAL,
                    DecisionRejection.of(session, decision, REVIEW_FAILED_REASON), e);
        }
    }

    private void store(String sourceIp, SessionClaims session, SignedDecision decision)
            throws RequestRejectedException {
        try {
            auditTrail.recordDecision(sourceIp, session, decider.prepare(decision, session));
        } catch (OrderRefusedException e) {
            throw DecisionRefusals.rejectionFor(e, session, decision);
        } catch (AuditFailureException e) {
            throw new DecisionRejectedException(ErrorCategory.INTERNAL,
                    DecisionRejection.of(session, decision, STORAGE_FAILED_REASON), e);
        }
    }

    private static JsonObject responseFor(SignedDecision decision) {
        DecisionTerms terms = decision.getTerms();
        JsonObject payload = new JsonObject();
        payload.addProperty(ResponseFactory.MESSAGE_FIELD, ORDER_DECIDED_MESSAGE);
        payload.addProperty(CreateOrderParser.FOLIO_FIELD, decision.getFolio().getValue());
        payload.addProperty(GetOrderHandler.STATUS_FIELD, terms.getDecision().getStatus().getDatabaseValue());
        payload.addProperty(DecideOrderParser.DECIDED_AT_FIELD, terms.getDecidedAt().getValue());

        return payload;
    }
}
