package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class VerifyIntegrityHandler implements ActionHandler {

    public static final String CHAIN_FIELD = "chain";
    public static final String STATUS_FIELD = "status";
    public static final String CONSISTENT_FIELD = "consistent";
    public static final String BROKEN_ENTRY_FIELD = "brokenEntryId";
    public static final String RECORDED_FIELD = "recorded";
    private static final String MISSING_SESSION_MESSAGE = "Integrity check reached the handler without a session";
    private static final String CHECK_FAILED_MESSAGE = "Audit log integrity could not be checked";

    private final IntegrityChecker checker;

    public VerifyIntegrityHandler(IntegrityChecker checker) {
        this.checker = checker;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        JsonObject payload = new JsonObject();
        payload.add(CHAIN_FIELD, toJson(verify(session, context.getSourceIp())));

        return payload;
    }

    private ChainReport verify(SessionClaims session, String sourceIp) throws RequestRejectedException {
        ChainReport report;
        try {
            report = checker.verifyChain(session, sourceIp);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, CHECK_FAILED_MESSAGE, e);
        }

        return report;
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
