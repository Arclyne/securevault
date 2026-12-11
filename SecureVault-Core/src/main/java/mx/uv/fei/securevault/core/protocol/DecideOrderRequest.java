package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.order.SignedDecision;


public final class DecideOrderRequest {

    private final SignedDecision decision;
    private final TotpCode totpCode;

    public DecideOrderRequest(SignedDecision decision, TotpCode totpCode) {
        this.decision = decision;
        this.totpCode = totpCode;
    }

    public SignedDecision getDecision() {
        return decision;
    }

    public TotpCode getTotpCode() {
        return totpCode;
    }
}
