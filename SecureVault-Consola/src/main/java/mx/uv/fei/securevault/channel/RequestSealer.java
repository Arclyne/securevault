package mx.uv.fei.securevault.channel;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Clock;
import java.util.UUID;

import javax.crypto.SecretKey;


public final class RequestSealer {

    private static final long MILLIS_PER_SECOND = 1000L;

    private final PublicKey proxyKey;
    private final AesGcmCipher cipher;
    private final Clock clock;
    private final MessageCodec messageCodec = new MessageCodec();
    private final FrameCodec frameCodec = new FrameCodec();

    public RequestSealer(PublicKey proxyKey, AesGcmCipher cipher, Clock clock) {
        this.proxyKey = proxyKey;
        this.cipher = cipher;
        this.clock = clock;
    }

    public SealedRequest seal(String body) throws GeneralSecurityException {
        ChannelMessage message = new ChannelMessage(clock.millis() / MILLIS_PER_SECOND,
                UUID.randomUUID().toString(), body);
        SecretKey messageKey = cipher.newKey();
        SealedData sealed = cipher.encrypt(messageKey, messageCodec.encode(message), ChannelAlgorithms.requestAad());
        RequestFrame frame = new RequestFrame(KeyWrapper.wrap(messageKey, proxyKey), sealed);

        return new SealedRequest(frameCodec.encodeRequest(frame), messageKey);
    }
}
