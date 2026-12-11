package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.order.OrderCatalog;
import mx.uv.fei.securevault.core.order.OrderSummary;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.PendingOrders;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class ListPendingOrdersHandler implements ActionHandler {

    public static final String ORDERS_FIELD = "orders";
    public static final String SKIPPED_FIELD = "skipped";
    public static final String REQUESTER_FIELD = "requester";
    public static final String CREATED_AT_FIELD = "createdAt";
    private static final Logger log = LoggerFactory.getLogger(ListPendingOrdersHandler.class);
    private static final String SKIPPED_LOG = "[{}] Pending order {} skipped: {}";
    private static final String MISSING_SESSION_MESSAGE = "Pending orders reached the handler without a session";
    private static final String READ_FAILED_MESSAGE = "Pending orders could not be read";
    private static final String AUDIT_FAILED_MESSAGE = "Skipped pending order could not be audited";

    private final OrderCatalog catalog;
    private final AuditTrail auditTrail;
    private final TraceIdGenerator traceIdGenerator;

    public ListPendingOrdersHandler(OrderCatalog catalog, AuditTrail auditTrail, TraceIdGenerator traceIdGenerator) {
        this.catalog = catalog;
        this.auditTrail = auditTrail;
        this.traceIdGenerator = traceIdGenerator;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        PendingOrders pending = readPending();
        for (OrderTamperedException skipped : pending.getSkipped()) {
            audit(context.getSourceIp(), new TamperingReport(session.getUsername(), skipped.getFolio(),
                    skipped.getTampering()));
        }
        JsonArray orders = new JsonArray();
        for (OrderSummary summary : pending.getSummaries()) {
            orders.add(toJson(summary));
        }
        JsonObject payload = new JsonObject();
        payload.add(ORDERS_FIELD, orders);
        payload.addProperty(SKIPPED_FIELD, pending.getSkipped().size());

        return payload;
    }

    private PendingOrders readPending() throws RequestRejectedException {
        PendingOrders pending;
        try {
            pending = catalog.pending();
        } catch (SQLException | GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, READ_FAILED_MESSAGE, e);
        }

        return pending;
    }

    private void audit(String sourceIp, TamperingReport report) throws RequestRejectedException {
        String traceId = traceIdGenerator.next();
        log.warn(SKIPPED_LOG, traceId, report.getFolio(), report.getTampering());
        try {
            auditTrail.orderTampered(sourceIp, report, traceId);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, AUDIT_FAILED_MESSAGE, e);
        }
    }

    private static JsonObject toJson(OrderSummary summary) {
        JsonObject order = new JsonObject();
        order.addProperty(CreateOrderParser.FOLIO_FIELD, summary.getFolio().getValue());
        order.addProperty(REQUESTER_FIELD, summary.getRequester().getValue());
        order.addProperty(CreateOrderParser.AMOUNT_FIELD, summary.getAmount().getValue());
        order.addProperty(CREATED_AT_FIELD, summary.getCreatedAt().getValue());

        return order;
    }
}
