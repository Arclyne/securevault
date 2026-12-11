package mx.uv.fei.securevault.channel;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.SecretKey;


public final class ResponseSealer {

    private static final String MISSING_BODY_MESSAGE = "Response body is required";

    private final AesGcmCipher cipher;
    private final FrameCodec frameCodec = new FrameCodec();

    public ResponseSealer(AesGcmCipher cipher) {
        this.cipher = cipher;
    }

    public String seal(String responseBody, SecretKey messageKey) throws GeneralSecurityException {
        Secrets.requireNotNull(responseBody, MISSING_BODY_MESSAGE);
        byte[] plaintext = responseBody.getBytes(StandardCharsets.UTF_8);
        SealedData sealed;
        try {
            sealed = cipher.encrypt(messageKey, plaintext, ChannelAlgorithms.responseAad());
        } finally {
            Secrets.wipe(plaintext);
        }

        return frameCodec.encodeResponse(sealed);
    }
}
