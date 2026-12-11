package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Username;


public final class DecisionRejection {

    private final Username authorizer;
    private final Folio folio;
    private final String reason;

    public DecisionRejection(Username authorizer, Folio folio, String reason) {
        this.authorizer = authorizer;
        this.folio = folio;
        this.reason = reason;
    }

    public Username getAuthorizer() {
        return authorizer;
    }

    public Folio getFolio() {
        return folio;
    }

    public String getReason() {
        return reason;
    }
}
