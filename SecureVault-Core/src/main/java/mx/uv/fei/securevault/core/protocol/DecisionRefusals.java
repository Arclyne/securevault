package mx.uv.fei.securevault.core.protocol;


import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.SignedDecision;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionFailure;
import mx.uv.fei.securevault.core.session.SessionProblem;


final class DecisionRefusals {

    private static final Map<OrderRefusal, SessionProblem> SESSION_PROBLEMS = sessionProblems();
    private static final Map<OrderRefusal, ErrorCategory> CATEGORIES = categories();

    private DecisionRefusals() {
    }

    static RequestRejectedException rejectionFor(OrderRefusedException refusal, SessionClaims session,
                                                 SignedDecision decision) {
        OrderRefusal reason = refusal.getRefusal();
        SessionProblem problem = SESSION_PROBLEMS.get(reason);
        Throwable cause = refusal.getCause();
        RequestRejectedException rejection;
        if (problem != null) {
            rejection = new SessionRejectedException(new SessionRejection(Action.DECIDE_ORDER,
                    SessionFailure.forSession(problem, session)));
        } else if (cause instanceof OrderTamperedException) {
            rejection = new TamperedOrderException(session, (OrderTamperedException) cause);
        } else {
            rejection = new DecisionRejectedException(CATEGORIES.getOrDefault(reason, ErrorCategory.INTERNAL),
                    DecisionRejection.of(session, decision, reason.name()), refusal);
        }

        return rejection;
    }

    private static Map<OrderRefusal, SessionProblem> sessionProblems() {
        Map<OrderRefusal, SessionProblem> problems = new EnumMap<>(OrderRefusal.class);
        problems.put(OrderRefusal.SESSION_REVOKED, SessionProblem.REVOKED);
        problems.put(OrderRefusal.ACCOUNT_CHANGED, SessionProblem.ACCOUNT_CHANGED);

        return Collections.unmodifiableMap(problems);
    }

    private static Map<OrderRefusal, ErrorCategory> categories() {
        Map<OrderRefusal, ErrorCategory> categories = new EnumMap<>(OrderRefusal.class);
        categories.put(OrderRefusal.ORDER_NOT_FOUND, ErrorCategory.INVALID_INPUT);
        categories.put(OrderRefusal.ORDER_NOT_PENDING, ErrorCategory.INVALID_INPUT);
        categories.put(OrderRefusal.SELF_DECISION, ErrorCategory.PERMISSION);
        categories.put(OrderRefusal.NOT_AUTHORIZER, ErrorCategory.PERMISSION);
        categories.put(OrderRefusal.INVALID_SIGNATURE, ErrorCategory.INTEGRITY);
        categories.put(OrderRefusal.ORDER_TAMPERED, ErrorCategory.INTEGRITY);
        categories.put(OrderRefusal.PUBLIC_KEY_UNAVAILABLE, ErrorCategory.INTERNAL);

        return Collections.unmodifiableMap(categories);
    }
}
