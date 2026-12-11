package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.util.Base64;

import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;


public final class ProxyAuthenticator {

    private static final String UNKNOWN_KEY_ID_MESSAGE = "Unknown Access Key ID";
    private static final String INVALID_SIGNATURE_MESSAGE = "Invalid HMAC signature";
    private static final String SIGNATURE_NOT_BASE64_MESSAGE = "HMAC signature is not Base64";
    private static final String HMAC_FAILURE_MESSAGE = "Could not compute the HMAC";

    private final AccessKeyId expectedKeyId;
    private final MessageAuthenticator messageAuthenticator;

    public ProxyAuthenticator(AccessKeyId expectedKeyId, MessageAuthenticator messageAuthenticator) {
        this.expectedKeyId = expectedKeyId;
        this.messageAuthenticator = messageAuthenticator;
    }

    public void authenticate(ProxyEnvelope envelope) throws RequestRejectedException {
        if (!expectedKeyId.getValue().equals(envelope.getKeyId())) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, UNKNOWN_KEY_ID_MESSAGE);
        }
        if (!signatureMatches(envelope, decodeSignature(envelope.getSignature()))) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, INVALID_SIGNATURE_MESSAGE);
        }
    }

    private byte[] decodeSignature(String signature) throws RequestRejectedException {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(signature);
        } catch (IllegalArgumentException e) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, SIGNATURE_NOT_BASE64_MESSAGE, e);
        }

        return decoded;
    }

    private boolean signatureMatches(ProxyEnvelope envelope, byte[] signature) throws RequestRejectedException {
        boolean matches;
        try {
            matches = messageAuthenticator.matches(envelope.getSignedContent(), signature);
        } catch (GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, HMAC_FAILURE_MESSAGE, e);
        }

        return matches;
    }
}
