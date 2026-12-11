package mx.uv.fei.securevault.channel;


import javax.crypto.SecretKey;


public final class ResponseOpener {

    private static final String INVALID_UTF8_MESSAGE = "Response is not valid UTF-8";

    private final AesGcmCipher cipher;
    private final FrameCodec frameCodec = new FrameCodec();

    public ResponseOpener(AesGcmCipher cipher) {
        this.cipher = cipher;
    }

    public String open(String line, SecretKey messageKey) throws ChannelException {
        SealedData sealed = frameCodec.decodeResponse(line);
        byte[] plaintext = cipher.decrypt(messageKey, sealed, ChannelAlgorithms.responseAad());

        return Utf8.decode(plaintext, INVALID_UTF8_MESSAGE);
    }
}
