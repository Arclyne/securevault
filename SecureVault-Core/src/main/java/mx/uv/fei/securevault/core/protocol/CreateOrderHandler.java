package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.order.CreationWindow;
import mx.uv.fei.securevault.core.order.OrderIntake;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderWrite;
import mx.uv.fei.securevault.core.order.SignedOrder;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionFailure;
import mx.uv.fei.securevault.core.session.SessionProblem;


public final class CreateOrderHandler implements ActionHandler {

    public static final String ORDER_CREATED_MESSAGE = "ORDER_CREATED";
    private static final String MISSING_SESSION_MESSAGE = "Order creation reached the handler without a session";
    private static final String SEALING_FAILED_MESSAGE = "Order could not be encrypted";
    private static final String STORAGE_FAILED_MESSAGE = "Order could not be stored with its audit entry";
    private static final Map<OrderRefusal, SessionProblem> SESSION_PROBLEMS = sessionProblems();

    private final CreateOrderParser parser = new CreateOrderParser();
    private final CreationWindow window;
    private final OrderIntake intake;
    private final AuditTrail auditTrail;

    public CreateOrderHandler(CreationWindow window, OrderIntake intake, AuditTrail auditTrail) {
        this.window = window;
        this.intake = intake;
        this.auditTrail = auditTrail;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        SignedOrder order = parser.parse(request);
        Folio folio = order.getOrder().getFolio();
        if (!window.admits(order.getOrder().getCreatedAt())) {
            throw new OrderRejectedException(new OrderRejection(session.getUsername(), folio,
                    OrderRefusal.CREATED_AT_OUT_OF_RANGE));
        }
        store(context.getSourceIp(), session, prepare(order, session));
        JsonObject payload = new JsonObject();
        payload.addProperty(ResponseFactory.MESSAGE_FIELD, ORDER_CREATED_MESSAGE);
        payload.addProperty(CreateOrderParser.FOLIO_FIELD, folio.getValue());

        return payload;
    }

    private OrderWrite prepare(SignedOrder order, SessionClaims session) throws RequestRejectedException {
        OrderWrite write;
        try {
            write = intake.prepare(order, session);
        } catch (GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, SEALING_FAILED_MESSAGE, e);
        }

        return write;
    }

    private void store(String sourceIp, SessionClaims session, OrderWrite write) throws RequestRejectedException {
        try {
            auditTrail.storeOrder(sourceIp, session, write);
        } catch (OrderRefusedException e) {
            throw rejectionFor(e, session, write.getFolio());
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, STORAGE_FAILED_MESSAGE, e);
        }
    }

    private static RequestRejectedException rejectionFor(OrderRefusedException refusal, SessionClaims session,
                                                         Folio folio) {
        SessionProblem problem = SESSION_PROBLEMS.get(refusal.getRefusal());
        RequestRejectedException rejection = new OrderRejectedException(new OrderRejection(session.getUsername(),
                folio, refusal.getRefusal()), refusal);
        if (problem != null) {
            rejection = new SessionRejectedException(new SessionRejection(Action.CREATE_ORDER,
                    SessionFailure.forSession(problem, session)));
        }

        return rejection;
    }

    private static Map<OrderRefusal, SessionProblem> sessionProblems() {
        Map<OrderRefusal, SessionProblem> problems = new EnumMap<>(OrderRefusal.class);
        problems.put(OrderRefusal.SESSION_REVOKED, SessionProblem.REVOKED);
        problems.put(OrderRefusal.ACCOUNT_CHANGED, SessionProblem.ACCOUNT_CHANGED);

        return Collections.unmodifiableMap(problems);
    }
}
