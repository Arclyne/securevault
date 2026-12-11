package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.regex.Pattern;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


class HybridChannelTest {

    private static final long EPOCH_SECONDS = 1765458000L;
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(EPOCH_SECONDS), ZoneOffset.UTC);
    private static final String BODY = "{\"action\":\"LOGIN\",\"username\":\"operador1\",\"note\":\"señal\"}";
    private static final String RESPONSE = "{\"status\":\"OK\",\"data\":{\"role\":\"OPERADOR\"}}";
    private static final Pattern UUID_FORMAT =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private final RequestSealer sealer =
            new RequestSealer(TestChannel.proxyKeys().getPublic(), TestChannel.cipher(), FIXED_CLOCK);
    private final RequestOpener opener = new RequestOpener(TestChannel.proxyKeys().getPrivate(), TestChannel.cipher());
    private final ResponseSealer responseSealer = new ResponseSealer(TestChannel.cipher());
    private final ResponseOpener responseOpener = new ResponseOpener(TestChannel.cipher());

    @Test
    void open_SealedRequest_ReturnsBody() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertEquals(BODY, opened.getMessage().getBody());
    }

    @Test
    void open_SealedRequest_ReturnsClockSeconds() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertEquals(EPOCH_SECONDS, opened.getMessage().getTimestamp());
    }

    @Test
    void open_SealedRequest_ReturnsUuidNonce() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertTrue(UUID_FORMAT.matcher(opened.getMessage().getNonce()).matches());
    }

    @Test
    void open_SealedRequest_RecoversMessageKey() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertArrayEquals(request.getMessageKey().getEncoded(), opened.getMessageKey().getEncoded());
    }

    @Test
    void seal_SealedRequest_HidesBody() throws GeneralSecurityException {
        SealedRequest request = sealer.seal(BODY);

        assertFalse(request.getLine().contains("operador1"));
    }

    @Test
    void seal_SameBodyTwice_ProducesDifferentLines() throws GeneralSecurityException {
        SealedRequest first = sealer.seal(BODY);

        SealedRequest second = sealer.seal(BODY);

        assertNotEquals(first.getLine(), second.getLine());
    }

    @Test
    void open_DataBitFlipped_ThrowsChannelException() throws GeneralSecurityException {
        String tampered = TestChannel.flipBit(sealer.seal(BODY).getLine(), FrameCodec.DATA_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(tampered));
    }

    @Test
    void open_IvBitFlipped_ThrowsChannelException() throws GeneralSecurityException {
        String tampered = TestChannel.flipBit(sealer.seal(BODY).getLine(), FrameCodec.IV_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(tampered));
    }

    @Test
    void open_WrappedKeyBitFlipped_ThrowsChannelException() throws GeneralSecurityException {
        String tampered = TestChannel.flipBit(sealer.seal(BODY).getLine(), FrameCodec.KEY_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(tampered));
    }

    @Test
    void open_SealedForOtherProxy_ThrowsChannelException() throws GeneralSecurityException {
        RequestSealer otherSealer =
                new RequestSealer(TestChannel.otherKeys().getPublic(), TestChannel.cipher(), FIXED_CLOCK);
        String line = otherSealer.seal(BODY).getLine();

        assertThrows(ChannelException.class, () -> opener.open(line));
    }

    @Test
    void openResponse_SealedResponse_ReturnsBody() throws GeneralSecurityException, ChannelException {
        OpenedRequest opened = opener.open(sealer.seal(BODY).getLine());
        String responseLine = responseSealer.seal(RESPONSE, opened.getMessageKey());

        String response = responseOpener.open(responseLine, opened.getMessageKey());

        assertEquals(RESPONSE, response);
    }

    @Test
    void openResponse_OtherMessageKey_ThrowsChannelException() throws GeneralSecurityException, ChannelException {
        OpenedRequest opened = opener.open(sealer.seal(BODY).getLine());
        String responseLine = responseSealer.seal(RESPONSE, opened.getMessageKey());
        SealedRequest unrelated = sealer.seal(BODY);

        assertThrows(ChannelException.class, () -> responseOpener.open(responseLine, unrelated.getMessageKey()));
    }

    @Test
    void openResponse_RequestReflected_ThrowsChannelException() throws GeneralSecurityException {
        SealedRequest request = sealer.seal(BODY);
        JsonObject reflected = JsonParser.parseString(request.getLine()).getAsJsonObject();
        reflected.remove(FrameCodec.KEY_FIELD);

        assertThrows(ChannelException.class,
                () -> responseOpener.open(reflected.toString(), request.getMessageKey()));
    }

    @Test
    void open_ResponseUsedAsRequest_ThrowsChannelException() throws GeneralSecurityException, ChannelException {
        OpenedRequest opened = opener.open(sealer.seal(BODY).getLine());
        String responseLine = responseSealer.seal(RESPONSE, opened.getMessageKey());

        assertThrows(ChannelException.class, () -> opener.open(responseLine));
    }
}
