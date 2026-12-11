package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.security.PublicKeyReader;
import mx.uv.fei.securevault.core.security.SignatureVerifier;


final class DecisionSignatureCheck {

    private final SignatureVerifier verifier;

    DecisionSignatureCheck(SignatureVerifier verifier) {
        this.verifier = verifier;
    }

    void requireSigned(OpenedOrder opened, Optional<StoredDecision> stored)
            throws OrderTamperedException, GeneralSecurityException {
        String folio = opened.getOrder().getFolio().getValue();
        Optional<Decision> decision = Decision.forStatus(opened.getStatus());
        if (decision.isPresent() != stored.isPresent()) {
            throw new OrderTamperedException(folio, OrderTampering.DECISION_MISSING);
        }
        if (decision.isPresent()) {
            requireAuthorizerSignature(opened, decision.get(), stored.get());
        }
    }

    private void requireAuthorizerSignature(OpenedOrder opened, Decision decision, StoredDecision stored)
            throws OrderTamperedException, GeneralSecurityException {
        String folio = opened.getOrder().getFolio().getValue();
        PublicKey key = keyOf(folio, stored);
        DecisionTerms terms = new DecisionTerms(decision, OrderTimestamp.at(stored.getDecidedAt()));
        if (!verifier.verify(key, SignedDecisionContent.of(opened, terms), signatureOf(folio, stored))) {
            throw new OrderTamperedException(folio, OrderTampering.AUTHORIZER_SIGNATURE_INVALID);
        }
    }

    private static PublicKey keyOf(String folio, StoredDecision stored) throws OrderTamperedException {
        PublicKey key;
        try {
            key = PublicKeyReader.read(stored.getAuthorizerKey().orElseThrow(
                    () -> new OrderTamperedException(folio, OrderTampering.AUTHORIZER_KEY_UNAVAILABLE)));
        } catch (GeneralSecurityException e) {
            throw new OrderTamperedException(folio, OrderTampering.AUTHORIZER_KEY_UNAVAILABLE, e);
        }

        return key;
    }

    private static OrderSignature signatureOf(String folio, StoredDecision stored) throws OrderTamperedException {
        OrderSignature signature;
        try {
            signature = OrderSignature.of(stored.getSignature());
        } catch (IllegalArgumentException e) {
            throw new OrderTamperedException(folio, OrderTampering.AUTHORIZER_SIGNATURE_INVALID, e);
        }

        return signature;
    }
}
