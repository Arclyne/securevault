package mx.uv.fei.securevault.proxy.forwarding;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.proxy.security.MessageSigner;


final class TestCoreKeys {

    static final String KEY_ID = "proxy-01";
    static final String NONCE = "0f8c1a52-6b7e-4d3a-9c21-5e4b7a8d9f10";
    private static final String ENCODED_KEY = "c2VjdXJldmF1bHQtcHJveHktdGVzdC1rZXktMzItYnl0ZXMh";
    private static final String ALGORITHM = "HmacSHA256";

    private TestCoreKeys() {
    }

    static SecretKey key() {
        return new SecretKeySpec(Base64.getDecoder().decode(ENCODED_KEY), ALGORITHM);
    }

    static MessageSigner signer() {
        return new MessageSigner(key());
    }

    static String signature(String content) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(key());

        return Base64.getEncoder().encodeToString(mac.doFinal(content.getBytes(StandardCharsets.UTF_8)));
    }
}
