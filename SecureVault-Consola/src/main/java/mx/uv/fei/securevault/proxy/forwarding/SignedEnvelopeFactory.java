package mx.uv.fei.securevault.proxy.forwarding;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Base64;
import java.util.function.Supplier;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.proxy.security.MessageSigner;


public final class SignedEnvelopeFactory {

    public static final String KEY_ID_FIELD = "keyId";
    public static final String TIMESTAMP_FIELD = "timestamp";
    public static final String NONCE_FIELD = "nonce";
    public static final String BODY_FIELD = "body";
    public static final String SIGNATURE_FIELD = "hmac";
    public static final String CLIENT_IP_FIELD = "clientIp";
    public static final String SIGNED_CONTENT_SEPARATOR = FrameFormat.LINE_END;
    private static final String TOO_LARGE_MESSAGE = "Signed envelope exceeds ";
    private static final long MILLIS_PER_SECOND = 1000L;
    private static final String MISSING_BODY_MESSAGE = "Body is required";
    private static final String MISSING_CLIENT_IP_MESSAGE = "Client IP is required";

    private final String accessKeyId;
    private final MessageSigner signer;
    private final Clock clock;
    private final Supplier<String> nonceSupplier;
    private final int maxEnvelopeBytes;
    private final Gson gson;

    public SignedEnvelopeFactory(String accessKeyId, MessageSigner signer, Clock clock,
                                 Supplier<String> nonceSupplier, int maxEnvelopeBytes) {
        this.accessKeyId = accessKeyId;
        this.signer = signer;
        this.clock = clock;
        this.nonceSupplier = nonceSupplier;
        this.maxEnvelopeBytes = maxEnvelopeBytes;
        this.gson = new GsonBuilder().disableHtmlEscaping().create();
    }

    public byte[] createFrame(String body, String clientIp)
            throws GeneralSecurityException, EnvelopeTooLargeException {
        if (body == null) {
            throw new IllegalArgumentException(MISSING_BODY_MESSAGE);
        }
        if (clientIp == null) {
            throw new IllegalArgumentException(MISSING_CLIENT_IP_MESSAGE);
        }
        long timestamp = clock.millis() / MILLIS_PER_SECOND;
        String nonce = nonceSupplier.get();
        String signedContent = String.join(SIGNED_CONTENT_SEPARATOR, accessKeyId, String.valueOf(timestamp),
                nonce, body);
        JsonObject envelope = new JsonObject();
        envelope.addProperty(KEY_ID_FIELD, accessKeyId);
        envelope.addProperty(TIMESTAMP_FIELD, timestamp);
        envelope.addProperty(NONCE_FIELD, nonce);
        envelope.addProperty(BODY_FIELD, body);
        envelope.addProperty(SIGNATURE_FIELD, Base64.getEncoder().encodeToString(signer.sign(signedContent)));
        envelope.addProperty(CLIENT_IP_FIELD, clientIp);
        byte[] line = gson.toJson(envelope).getBytes(StandardCharsets.UTF_8);
        requireWithinLimit(line);

        return appendLineEnd(line);
    }

    private void requireWithinLimit(byte[] line) throws EnvelopeTooLargeException {
        if (line.length > maxEnvelopeBytes) {
            throw new EnvelopeTooLargeException(TOO_LARGE_MESSAGE + maxEnvelopeBytes + FrameFormat.BYTES_SUFFIX);
        }
    }

    private byte[] appendLineEnd(byte[] line) {
        byte[] lineEnd = FrameFormat.LINE_END.getBytes(StandardCharsets.UTF_8);
        byte[] frame = new byte[line.length + lineEnd.length];
        System.arraycopy(line, 0, frame, 0, line.length);
        System.arraycopy(lineEnd, 0, frame, line.length, lineEnd.length);

        return frame;
    }
}
