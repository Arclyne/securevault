package mx.uv.fei.securevault.channel;


import javax.crypto.SecretKey;


public final class ResponseOpener {

    private static final String INVALID_UTF8_MESSAGE = "Response is not valid UTF-8";
    private static final String MISSING_LINE_MESSAGE = "Response line is required";

    private final AesGcmCipher cipher;
    private final FrameCodec frameCodec = new FrameCodec();

    public ResponseOpener(AesGcmCipher cipher) {
        this.cipher = cipher;
    }

    public String open(String line, SecretKey messageKey) throws ChannelException {
        Secrets.requireNotNull(line, MISSING_LINE_MESSAGE);
        SealedData sealed = frameCodec.decodeResponse(line);
        byte[] plaintext = cipher.decrypt(messageKey, sealed, ChannelAlgorithms.responseAad());
        String response;
        try {
            response = Utf8.decode(plaintext, INVALID_UTF8_MESSAGE);
        } finally {
            Secrets.wipe(plaintext);
        }

        return response;
    }
}
