package mx.uv.fei.securevault.core.security;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import javax.crypto.Mac;
import javax.crypto.SecretKey;


public final class MessageAuthenticator {

    public static final String ALGORITHM = "HmacSHA256";

    private final SecretKey key;

    public MessageAuthenticator(SecretKey key) {
        this.key = key;
    }

    public byte[] sign(String content) throws GeneralSecurityException {
        return sign(content.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] sign(byte[] content) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(key);

        return mac.doFinal(content);
    }

    public boolean matches(String content, byte[] receivedSignature) throws GeneralSecurityException {
        return MessageDigest.isEqual(sign(content), receivedSignature);
    }
}
