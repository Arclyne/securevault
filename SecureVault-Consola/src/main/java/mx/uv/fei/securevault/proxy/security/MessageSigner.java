package mx.uv.fei.securevault.proxy.security;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.Mac;
import javax.crypto.SecretKey;


public final class MessageSigner {

    public static final String ALGORITHM = "HmacSHA256";

    private final SecretKey key;

    public MessageSigner(SecretKey key) {
        this.key = key;
    }

    public byte[] sign(String content) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(key);

        return mac.doFinal(content.getBytes(StandardCharsets.UTF_8));
    }
}
