package mx.uv.fei.securevault.client.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;

import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.ReceivedDocument;


public final class RequesterSignatureCheck {

    private static final String KEY_ALGORITHM = "RSA";

    private RequesterSignatureCheck() {
    }

    public static SignatureVerdict verify(OrderDetail order) {
        SignatureVerdict verdict;
        if (!documentsMatch(order)) {
            verdict = SignatureVerdict.DOCUMENT_MISMATCH;
        } else {
            verdict = verifySignature(order);
        }

        return verdict;
    }

    private static boolean documentsMatch(OrderDetail order) {
        boolean match = !order.getDocuments().isEmpty();
        for (ReceivedDocument document : order.getDocuments()) {
            match = match && document.matchesHash();
        }

        return match;
    }

    private static SignatureVerdict verifySignature(OrderDetail order) {
        SignatureVerdict verdict;
        try {
            PublicKey key = KeyFactory.getInstance(KEY_ALGORITHM)
                    .generatePublic(new X509EncodedKeySpec(order.getRequesterPublicKey()));
            verdict = verdictFor(order, key);
        } catch (GeneralSecurityException e) {
            verdict = SignatureVerdict.UNREADABLE_KEY;
        }

        return verdict;
    }

    private static SignatureVerdict verdictFor(OrderDetail order, PublicKey key) {
        boolean valid;
        try {
            valid = DigitalSigner.verify(order.toSignedOrderText(), order.getRequesterSignature(), key);
        } catch (GeneralSecurityException e) {
            valid = false;
        }

        return valid ? SignatureVerdict.VALID : SignatureVerdict.INVALID_SIGNATURE;
    }
}
