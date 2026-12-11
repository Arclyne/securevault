package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


class SignedEnvelopeFactoryTest {

    private static final long EPOCH_SECONDS = 1765458000L;
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(EPOCH_SECONDS, 999_000_000L),
            ZoneOffset.UTC);
    private static final String PADDED_VALUE = "QUJD==";
    private static final String BODY = "{\"action\":\"PING\",\"doc\":\"" + PADDED_VALUE + "\"}";
    private static final String CLIENT_IP = "192.168.1.30";
    private static final int LARGE_LIMIT = 1024 * 1024;

    @Test
    void createFrame_ValidBody_EndsWithLineFeed() throws GeneralSecurityException, EnvelopeTooLargeException {
        byte[] frame = factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP);

        assertEquals(FrameFormat.LINE_FEED, frame[frame.length - 1]);
    }

    @Test
    void createFrame_ValidBody_SignsKeyTimestampNonceAndBody()
            throws GeneralSecurityException, EnvelopeTooLargeException {
        String expected = TestCoreKeys.signature(String.join(SignedEnvelopeFactory.SIGNED_CONTENT_SEPARATOR,
                TestCoreKeys.KEY_ID, String.valueOf(EPOCH_SECONDS), TestCoreKeys.NONCE, BODY));

        JsonObject envelope = parse(factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP));

        assertEquals(expected, envelope.get(SignedEnvelopeFactory.SIGNATURE_FIELD).getAsString());
    }

    @Test
    void createFrame_FixedClock_WritesEpochSeconds() throws GeneralSecurityException, EnvelopeTooLargeException {
        JsonObject envelope = parse(factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP));

        assertEquals(EPOCH_SECONDS, envelope.get(SignedEnvelopeFactory.TIMESTAMP_FIELD).getAsLong());
    }

    @Test
    void createFrame_ValidBody_KeepsBodyUnchanged() throws GeneralSecurityException, EnvelopeTooLargeException {
        JsonObject envelope = parse(factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP));

        assertEquals(BODY, envelope.get(SignedEnvelopeFactory.BODY_FIELD).getAsString());
    }

    @Test
    void createFrame_BodyWithPadding_DoesNotEscapeEqualsSign()
            throws GeneralSecurityException, EnvelopeTooLargeException {
        String line = new String(factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP), StandardCharsets.UTF_8);

        assertTrue(line.contains(PADDED_VALUE));
    }

    @Test
    void createFrame_ClientIp_AddsClientIpField() throws GeneralSecurityException, EnvelopeTooLargeException {
        JsonObject envelope = parse(factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP));

        assertEquals(CLIENT_IP, envelope.get(SignedEnvelopeFactory.CLIENT_IP_FIELD).getAsString());
    }

    @Test
    void createFrame_KeyId_AddsAccessKeyId() throws GeneralSecurityException, EnvelopeTooLargeException {
        JsonObject envelope = parse(factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP));

        assertEquals(TestCoreKeys.KEY_ID, envelope.get(SignedEnvelopeFactory.KEY_ID_FIELD).getAsString());
    }

    @Test
    void createFrame_EnvelopeAtLimit_ReturnsWholeFrame() throws GeneralSecurityException, EnvelopeTooLargeException {
        int lineBytes = factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP).length - 1;

        byte[] frame = factory(lineBytes).createFrame(BODY, CLIENT_IP);

        assertEquals(lineBytes + 1, frame.length);
    }

    @Test
    void createFrame_EnvelopeAboveLimit_ThrowsEnvelopeTooLargeException()
            throws GeneralSecurityException, EnvelopeTooLargeException {
        int lineBytes = factory(LARGE_LIMIT).createFrame(BODY, CLIENT_IP).length - 1;
        SignedEnvelopeFactory factory = factory(lineBytes - 1);

        assertThrows(EnvelopeTooLargeException.class, () -> factory.createFrame(BODY, CLIENT_IP));
    }

    @Test
    void createFrame_NullBody_ThrowsIllegalArgumentException() {
        SignedEnvelopeFactory factory = factory(LARGE_LIMIT);

        assertThrows(IllegalArgumentException.class, () -> factory.createFrame(null, CLIENT_IP));
    }

    @Test
    void createFrame_NullClientIp_ThrowsIllegalArgumentException() {
        SignedEnvelopeFactory factory = factory(LARGE_LIMIT);

        assertThrows(IllegalArgumentException.class, () -> factory.createFrame(BODY, null));
    }

    private SignedEnvelopeFactory factory(int maxEnvelopeBytes) {
        return new SignedEnvelopeFactory(TestCoreKeys.KEY_ID, TestCoreKeys.signer(), FIXED_CLOCK,
                () -> TestCoreKeys.NONCE, maxEnvelopeBytes);
    }

    private JsonObject parse(byte[] frame) {
        return JsonParser.parseString(new String(frame, StandardCharsets.UTF_8).trim()).getAsJsonObject();
    }
}
