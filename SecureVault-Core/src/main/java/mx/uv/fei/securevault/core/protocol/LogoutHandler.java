package mx.uv.fei.securevault.core.protocol;


import java.sql.SQLException;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.session.RevocationStore;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionFailure;
import mx.uv.fei.securevault.core.session.SessionProblem;


public final class LogoutHandler implements ActionHandler {

    public static final String LOGGED_OUT_MESSAGE = "LOGGED_OUT";
    private static final String MISSING_SESSION_MESSAGE = "Logout reached the handler without a session";
    private static final String LOGOUT_UNAVAILABLE_MESSAGE = "Logout could not be completed";
    private static final String LOGOUT_NOT_AUDITED_MESSAGE = "Logout could not be audited";

    private final RevocationStore revocations;
    private final AuditTrail auditTrail;

    public LogoutHandler(RevocationStore revocations, AuditTrail auditTrail) {
        this.revocations = revocations;
        this.auditTrail = auditTrail;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        if (!revoke(session)) {
            throw new SessionRejectedException(new SessionRejection(Action.LOGOUT,
                    SessionFailure.forSession(SessionProblem.REVOKED, session)));
        }
        recordLogout(context.getSourceIp(), session);
        JsonObject payload = new JsonObject();
        payload.addProperty(ResponseFactory.MESSAGE_FIELD, LOGGED_OUT_MESSAGE);

        return payload;
    }

    private boolean revoke(SessionClaims session) throws RequestRejectedException {
        boolean revoked;
        try {
            revoked = revocations.revoke(session);
        } catch (SQLException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, LOGOUT_UNAVAILABLE_MESSAGE, e);
        }

        return revoked;
    }

    private void recordLogout(String sourceIp, SessionClaims session) throws RequestRejectedException {
        try {
            auditTrail.logoutSucceeded(sourceIp, session);
        } catch (AuditFailureException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, LOGOUT_NOT_AUDITED_MESSAGE, e);
        }
    }
}
