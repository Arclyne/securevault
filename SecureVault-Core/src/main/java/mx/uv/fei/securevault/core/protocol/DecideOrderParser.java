package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.order.DecisionTerms;
import mx.uv.fei.securevault.core.order.SignedDecision;
import mx.uv.fei.securevault.core.security.CanonicalBase64;


public final class DecideOrderParser {

    public static final String DECISION_FIELD = "decision";
    public static final String DECIDED_AT_FIELD = "decidedAt";
    public static final String TOTP_CODE_FIELD = "totpCode";
    public static final String SIGNATURE_FIELD = "authorizerSignature";

    public DecideOrderRequest parse(JsonObject request) throws RequestRejectedException {
        DecideOrderRequest parsed;
        try {
            DecisionTerms terms = new DecisionTerms(Decision.fromProtocolValue(JsonFields.text(request,
                    DECISION_FIELD)), OrderTimestamp.of(JsonFields.text(request, DECIDED_AT_FIELD)));
            SignedDecision decision = new SignedDecision(Folio.of(JsonFields.text(request,
                    CreateOrderParser.FOLIO_FIELD)), terms,
                    OrderSignature.of(CanonicalBase64.decode(JsonFields.text(request, SIGNATURE_FIELD))));
            parsed = new DecideOrderRequest(decision, TotpCode.of(JsonFields.text(request, TOTP_CODE_FIELD)));
        } catch (IllegalArgumentException e) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, e.getMessage(), e);
        }

        return parsed;
    }
}
