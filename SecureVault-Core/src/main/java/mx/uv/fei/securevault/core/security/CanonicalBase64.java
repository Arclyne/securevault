package mx.uv.fei.securevault.core.security;


import java.util.Base64;


public final class CanonicalBase64 {

    private static final Base64.Encoder ENCODER = Base64.getEncoder();
    private static final Base64.Decoder DECODER = Base64.getDecoder();
    private static final String NOT_CANONICAL_MESSAGE = "Value is not canonical Base64";

    private CanonicalBase64() {
    }

    public static byte[] decode(String encoded) {
        if (encoded == null) {
            throw new IllegalArgumentException(NOT_CANONICAL_MESSAGE);
        }
        byte[] decoded;
        try {
            decoded = DECODER.decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(NOT_CANONICAL_MESSAGE, e);
        }
        if (!ENCODER.encodeToString(decoded).equals(encoded)) {
            throw new IllegalArgumentException(NOT_CANONICAL_MESSAGE);
        }

        return decoded;
    }
}
