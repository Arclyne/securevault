package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.List;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.order.OrderIntegrity;
import mx.uv.fei.securevault.core.order.OrderVerdict;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class VerifyIntegrityHandler implements ActionHandler {

    public static final String CHAIN_FIELD = "chain";
    public static final String STATUS_FIELD = "status";
    public static final String CONSISTENT_FIELD = "consistent";
    public static final String BROKEN_ENTRY_FIELD = "brokenEntryId";
    public static final String RECORDED_FIELD = "recorded";
    public static final String ORDERS_FIELD = "orders";
    public static final String CORRUPT_ORDERS_FIELD = "corruptOrders";
    public static final String RECORDED_ORDERS_FIELD = "recordedOrders";
    private static final String MISSING_SESSION_MESSAGE = "Integrity check reached the handler without a session";
    private static final String CHECK_FAILED_MESSAGE = "Audit log integrity could not be checked";
    private static final String ORDERS_FAILED_MESSAGE = "Orders could not be checked";

    private final IntegrityChecker checker;
    private final OrderIntegrity orders;
    private final CorruptOrderRecorder recorder;

    public VerifyIntegrityHandler(IntegrityChecker checker, OrderIntegrity orders, CorruptOrderRecorder recorder) {
        this.checker = checker;
        this.orders = orders;
        this.recorder = recorder;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        ChainReport chain = verifyChain(session, context.getSourceIp());
        List<OrderVerdict> verdicts = verifyOrders();
        int recorded = recorder.recordCorrupt(context.getSourceIp(), session, verdicts);
        JsonObject payload = new JsonObject();
        payload.add(CHAIN_FIELD, toJson(chain));
        payload.add(ORDERS_FIELD, OrderVerdictJson.toJson(verdicts));
        payload.addProperty(CORRUPT_ORDERS_FIELD, verdicts.stream().filter(verdict -> !verdict.isCorrect()).count());
        payload.addProperty(RECORDED_ORDERS_FIELD, recorded);

        return payload;
    }

    private ChainReport verifyChain(SessionClaims session, String sourceIp) throws RequestRejectedException {
        ChainReport report;
        try {
            report = checker.verifyChain(session, sourceIp);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, CHECK_FAILED_MESSAGE, e);
        }

        return report;
    }

    private List<OrderVerdict> verifyOrders() throws RequestRejectedException {
        List<OrderVerdict> verdicts;
        try {
            verdicts = orders.verifyAll();
        } catch (SQLException | GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, ORDERS_FAILED_MESSAGE, e);
        }

        return verdicts;
    }

    private static JsonObject toJson(ChainReport report) {
        JsonObject chain = new JsonObject();
        chain.addProperty(STATUS_FIELD, report.getStatus());
        chain.addProperty(CONSISTENT_FIELD, report.isConsistent());
        chain.addProperty(BROKEN_ENTRY_FIELD, report.getBrokenEntryId().orElse(null));
        chain.addProperty(RECORDED_FIELD, report.isRecorded());

        return chain;
    }
}
