package mx.uv.fei.securevault.client.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;


public final class DigitalSigner {

    private static final String ALGORITHM = "SHA256withRSA";

    private DigitalSigner() {
    }

    public static byte[] sign(String signedText, PrivateKey privateKey) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(ALGORITHM);
        signature.initSign(privateKey);
        signature.update(signedText.getBytes(StandardCharsets.UTF_8));
        return signature.sign();
    }

    public static boolean verify(String signedText, byte[] signatureBytes, PublicKey publicKey)
            throws GeneralSecurityException {
        Signature signature = Signature.getInstance(ALGORITHM);
        signature.initVerify(publicKey);
        signature.update(signedText.getBytes(StandardCharsets.UTF_8));
        return signature.verify(signatureBytes);
    }
}