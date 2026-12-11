package mx.uv.fei.securevault.channel;


import java.security.PrivateKey;

import javax.crypto.SecretKey;


public final class RequestOpener {

    private final PrivateKey proxyKey;
    private final AesGcmCipher cipher;
    private final MessageCodec messageCodec = new MessageCodec();
    private final FrameCodec frameCodec = new FrameCodec();

    public RequestOpener(PrivateKey proxyKey, AesGcmCipher cipher) {
        this.proxyKey = proxyKey;
        this.cipher = cipher;
    }

    public OpenedRequest open(String line) throws ChannelException {
        RequestFrame frame = frameCodec.decodeRequest(line);
        SecretKey messageKey = KeyWrapper.unwrap(frame.getWrappedKey(), proxyKey);
        byte[] plaintext = cipher.decrypt(messageKey, frame.getSealedData(), ChannelAlgorithms.requestAad());

        return new OpenedRequest(messageCodec.decode(plaintext), messageKey);
    }
}
