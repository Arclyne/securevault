package mx.uv.fei.securevault.core.security;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;

import mx.uv.fei.securevault.core.domain.OrderSignature;


public final class SignatureVerifier {

    public static final String ALGORITHM = "SHA256withRSA";

    public boolean verify(PublicKey key, byte[] content, OrderSignature signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(key);
        verifier.update(content);
        boolean valid;
        try {
            valid = verifier.verify(signature.getBytes());
        } catch (SignatureException e) {
            valid = false;
        }

        return valid;
    }
}
