package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;

import mx.uv.fei.securevault.core.session.SessionClaims;


public final class RequestContext {

    private final String sourceIp;
    private final Optional<SessionClaims> session;

    public RequestContext(String sourceIp) {
        this.sourceIp = sourceIp;
        this.session = Optional.empty();
    }

    public RequestContext(String sourceIp, SessionClaims session) {
        this.sourceIp = sourceIp;
        this.session = Optional.of(session);
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public Optional<SessionClaims> getSession() {
        return session;
    }
}
