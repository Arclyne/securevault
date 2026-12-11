package mx.uv.fei.securevault.client.domain;

import java.util.Arrays;


public final class SignedDecision {

    private final String folio;
    private final Decision decision;
    private final String decidedAt;
    private final byte[] signature;

    public SignedDecision(String folio, Decision decision, String decidedAt, byte[] signature) {
        this.folio = folio;
        this.decision = decision;
        this.decidedAt = decidedAt;
        this.signature = Arrays.copyOf(signature, signature.length);
    }

    public String getFolio() {
        return folio;
    }

    public Decision getDecision() {
        return decision;
    }

    public String getDecidedAt() {
        return decidedAt;
    }

    public byte[] getSignature() {
        return Arrays.copyOf(signature, signature.length);
    }
}
