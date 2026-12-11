package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.util.Base64;

import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;


public final class ProxyAuthenticator {

    private final AccessKeyId expectedKeyId;
    private final MessageAuthenticator messageAuthenticator;

    public ProxyAuthenticator(AccessKeyId expectedKeyId, MessageAuthenticator messageAuthenticator) {
        this.expectedKeyId = expectedKeyId;
        this.messageAuthenticator = messageAuthenticator;
    }

    public void authenticate(ProxyEnvelope envelope) throws RequestRejectedException {
        if (!expectedKeyId.getValue().equals(envelope.getKeyId())) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Access Key ID desconocido");
        }
        if (!signatureMatches(envelope, decodeSignature(envelope.getSignature()))) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Firma HMAC inválida");
        }
    }

    private byte[] decodeSignature(String signature) throws RequestRejectedException {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(signature);
        } catch (IllegalArgumentException e) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "La firma HMAC no es Base64", e);
        }

        return decoded;
    }

    private boolean signatureMatches(ProxyEnvelope envelope, byte[] signature) throws RequestRejectedException {
        boolean matches;
        try {
            matches = messageAuthenticator.matches(envelope.getSignedContent(), signature);
        } catch (GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, "No se pudo calcular el HMAC", e);
        }

        return matches;
    }
}
