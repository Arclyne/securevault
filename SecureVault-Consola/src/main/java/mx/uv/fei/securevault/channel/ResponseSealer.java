package mx.uv.fei.securevault.channel;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.SecretKey;


public final class ResponseSealer {

    private final AesGcmCipher cipher;
    private final FrameCodec frameCodec = new FrameCodec();

    public ResponseSealer(AesGcmCipher cipher) {
        this.cipher = cipher;
    }

    public String seal(String responseBody, SecretKey messageKey) throws GeneralSecurityException {
        SealedData sealed = cipher.encrypt(messageKey, responseBody.getBytes(StandardCharsets.UTF_8),
                ChannelAlgorithms.responseAad());

        return frameCodec.encodeResponse(sealed);
    }
}
