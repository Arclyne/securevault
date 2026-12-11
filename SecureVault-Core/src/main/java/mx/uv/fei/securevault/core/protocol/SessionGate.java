package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;

import mx.uv.fei.securevault.core.session.InvalidSessionException;
import mx.uv.fei.securevault.core.session.SessionAuthenticator;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionFailure;
import mx.uv.fei.securevault.core.session.SessionProblem;
import mx.uv.fei.securevault.core.session.SessionToken;


public final class SessionGate {

    public static final String TOKEN_FIELD = "token";
    private static final String SESSION_UNAVAILABLE_MESSAGE = "Session could not be checked";

    private final SessionAuthenticator authenticator;

    public SessionGate(SessionAuthenticator authenticator) {
        this.authenticator = authenticator;
    }

    public RequestContext admit(ActionRequest request, Access access, String sourceIp)
            throws RequestRejectedException {
        RequestContext context = new RequestContext(sourceIp);
        if (access.requiresSession()) {
            SessionClaims session = authenticate(request);
            if (!access.allows(session.getRole())) {
                throw new PermissionDeniedException(new PermissionDenial(session.getUsername(),
                        request.getAction()));
            }
            context = new RequestContext(sourceIp, session);
        }

        return context;
    }

    private SessionClaims authenticate(ActionRequest request) throws RequestRejectedException {
        Optional<String> token = request.getText(TOKEN_FIELD);
        if (!token.isPresent()) {
            throw rejected(request.getAction(), SessionFailure.anonymous(SessionProblem.MISSING));
        }
        SessionClaims session;
        try {
            session = authenticator.authenticate(SessionToken.parse(token.get()));
        } catch (InvalidSessionException e) {
            throw rejected(request.getAction(), e.getFailure());
        } catch (SQLException | GeneralSecurityException | IllegalStateException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, SESSION_UNAVAILABLE_MESSAGE, e);
        }

        return session;
    }

    private static SessionRejectedException rejected(Action action, SessionFailure failure) {
        return new SessionRejectedException(new SessionRejection(action, failure));
    }
}
