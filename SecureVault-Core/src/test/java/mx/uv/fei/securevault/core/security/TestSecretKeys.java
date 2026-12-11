package mx.uv.fei.securevault.core.security;


import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;


public final class TestSecretKeys {

    public static final String ENCODED_DATA_KEY = "c2VjdXJldmF1bHQtZGF0YS1rZXktMzItYnl0ZXMhISE=";
    public static final String ENCODED_OTHER_DATA_KEY = "c2VjdXJldmF1bHQtb3RoZXItZGF0YS1rZXktMzJieSE=";
    public static final String ENCODED_LOG_KEY = "c2VjdXJldmF1bHQtbG9nLWtleS1mb3ItZGItdGVzdHMtMzJiIQ==";
    public static final String ENCODED_TOKEN_KEY = "c2VjdXJldmF1bHQtdG9rZW4ta2V5LWZvci10ZXN0cy0zMi1ieXRlcw==";

    private TestSecretKeys() {
    }

    public static SecretKey dataKey() {
        return aesKey(ENCODED_DATA_KEY);
    }

    public static SecretKey otherDataKey() {
        return aesKey(ENCODED_OTHER_DATA_KEY);
    }

    public static SecretKey tokenKey() {
        return new SecretKeySpec(Base64.getDecoder().decode(ENCODED_TOKEN_KEY), MessageAuthenticator.ALGORITHM);
    }

    private static SecretKey aesKey(String encodedKey) {
        return new SecretKeySpec(Base64.getDecoder().decode(encodedKey), FieldCipher.ALGORITHM);
    }
}
