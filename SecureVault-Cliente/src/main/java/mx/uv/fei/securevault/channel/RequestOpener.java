package mx.uv.fei.securevault.channel;


import java.security.PrivateKey;

import javax.crypto.SecretKey;


public final class RequestOpener {

    private static final String MISSING_LINE_MESSAGE = "Request line is required";

    private final PrivateKey proxyKey;
    private final AesGcmCipher cipher;
    private final MessageCodec messageCodec = new MessageCodec();
    private final FrameCodec frameCodec = new FrameCodec();

    public RequestOpener(PrivateKey proxyKey, AesGcmCipher cipher) {
        this.proxyKey = proxyKey;
        this.cipher = cipher;
    }

    public OpenedRequest open(String line) throws ChannelException {
        Secrets.requireNotNull(line, MISSING_LINE_MESSAGE);
        RequestFrame frame = frameCodec.decodeRequest(line);
        SecretKey messageKey = KeyWrapper.unwrap(frame.getWrappedKey(), proxyKey);
        byte[] plaintext = cipher.decrypt(messageKey, frame.getSealedData(), ChannelAlgorithms.requestAad());
        ChannelMessage message;
        try {
            message = messageCodec.decode(plaintext);
        } finally {
            Secrets.wipe(plaintext);
        }

        return new OpenedRequest(message, messageKey);
    }
}
