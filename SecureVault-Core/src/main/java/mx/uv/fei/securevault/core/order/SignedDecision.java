package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;


public final class SignedDecision {

    private static final String MISSING_PART_MESSAGE = "Folio, terms and signature are required";

    private final Folio folio;
    private final DecisionTerms terms;
    private final OrderSignature signature;

    public SignedDecision(Folio folio, DecisionTerms terms, OrderSignature signature) {
        if (folio == null || terms == null || signature == null) {
            throw new IllegalArgumentException(MISSING_PART_MESSAGE);
        }
        this.folio = folio;
        this.terms = terms;
        this.signature = signature;
    }

    public Folio getFolio() {
        return folio;
    }

    public DecisionTerms getTerms() {
        return terms;
    }

    public OrderSignature getSignature() {
        return signature;
    }
}
