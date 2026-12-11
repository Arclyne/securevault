package mx.uv.fei.securevault.core.session;


public final class IssuedToken {

    private final SessionToken token;
    private final SessionClaims claims;

    IssuedToken(SessionToken token, SessionClaims claims) {
        this.token = token;
        this.claims = claims;
    }

    public SessionToken getToken() {
        return token;
    }

    public SessionClaims getClaims() {
        return claims;
    }
}
