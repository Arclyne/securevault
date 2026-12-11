package mx.uv.fei.securevault.client.controller;

import java.util.Arrays;

import mx.uv.fei.securevault.client.domain.SignedDecision;


final class PreparedDecision implements AutoCloseable {

    private final SignedDecision decision;
    private final char[] totpCode;

    PreparedDecision(SignedDecision decision, char[] totpCode) {
        this.decision = decision;
        this.totpCode = totpCode;
    }

    SignedDecision getDecision() {
        return decision;
    }

    char[] getTotpCode() {
        return totpCode;
    }

    @Override
    public void close() {
        Arrays.fill(totpCode, '\0');
    }
}
