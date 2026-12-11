package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.security.PublicKeyReader;
import mx.uv.fei.securevault.core.security.SignatureVerifier;


final class DecisionSignatureCheck {

    private final SignatureVerifier verifier;

    DecisionSignatureCheck(SignatureVerifier verifier) {
        this.verifier = verifier;
    }

    void requireSigned(OpenedOrder opened, Optional<StoredDecision> stored)
            throws OrderTamperedException, GeneralSecurityException {
        String folio = folioOf(opened);
        Optional<Decision> decision = Decision.forStatus(opened.getStatus());
        if (decision.isPresent() != stored.isPresent()) {
            throw new OrderTamperedException(folio, OrderTampering.DECISION_MISSING);
        }
        if (decision.isPresent()) {
            requireAllowedAuthorizer(opened, stored.get().getAuthorizer());
            requireAuthorizerSignature(opened, decision.get(), stored.get());
        }
    }

    private static void requireAllowedAuthorizer(OpenedOrder opened, StoredAuthorizer authorizer)
            throws OrderTamperedException {
        boolean authorizerRole = authorizer.getRole().filter(Role.AUTHORIZER.getDatabaseValue()::equals).isPresent();
        boolean otherUser = authorizer.getUsername().filter(name -> !name.equals(opened.getRequester().getValue()))
                .isPresent();
        if (!authorizerRole || !otherUser) {
            throw new OrderTamperedException(folioOf(opened), OrderTampering.AUTHORIZER_NOT_ALLOWED);
        }
    }

    private void requireAuthorizerSignature(OpenedOrder opened, Decision decision, StoredDecision stored)
            throws OrderTamperedException, GeneralSecurityException {
        String folio = folioOf(opened);
        PublicKey key = keyOf(folio, stored.getAuthorizer());
        DecisionTerms terms = new DecisionTerms(decision, decidedAtOf(folio, stored));
        if (!verifier.verify(key, SignedDecisionContent.of(opened, terms), signatureOf(folio, stored))) {
            throw new OrderTamperedException(folio, OrderTampering.AUTHORIZER_SIGNATURE_INVALID);
        }
    }

    private static PublicKey keyOf(String folio, StoredAuthorizer authorizer) throws OrderTamperedException {
        PublicKey key;
        try {
            key = PublicKeyReader.read(authorizer.getPublicKey().orElseThrow(
                    () -> new OrderTamperedException(folio, OrderTampering.AUTHORIZER_KEY_UNAVAILABLE)));
        } catch (GeneralSecurityException e) {
            throw new OrderTamperedException(folio, OrderTampering.AUTHORIZER_KEY_UNAVAILABLE, e);
        }

        return key;
    }

    private static OrderTimestamp decidedAtOf(String folio, StoredDecision stored) throws OrderTamperedException {
        Instant decidedAt = stored.getDecidedAt().orElseThrow(
                () -> new OrderTamperedException(folio, OrderTampering.DECISION_MISSING));
        OrderTimestamp timestamp;
        try {
            timestamp = OrderTimestamp.at(decidedAt);
        } catch (IllegalArgumentException e) {
            throw new OrderTamperedException(folio, OrderTampering.INVALID_VALUE, e);
        }

        return timestamp;
    }

    private static OrderSignature signatureOf(String folio, StoredDecision stored) throws OrderTamperedException {
        byte[] bytes = stored.getSignature().orElseThrow(
                () -> new OrderTamperedException(folio, OrderTampering.DECISION_MISSING));
        OrderSignature signature;
        try {
            signature = OrderSignature.of(bytes);
        } catch (IllegalArgumentException e) {
            throw new OrderTamperedException(folio, OrderTampering.AUTHORIZER_SIGNATURE_INVALID, e);
        }

        return signature;
    }

    private static String folioOf(OpenedOrder opened) {
        return opened.getOrder().getFolio().getValue();
    }
}
