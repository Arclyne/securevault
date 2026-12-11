package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.GeneralSecurityException;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;


class RequestOpenerTest {

    private static final Pattern UUID_FORMAT =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private final RequestSealer sealer = TestChannel.sealer();
    private final RequestOpener opener = TestChannel.opener();

    @Test
    void open_SealedRequest_ReturnsBody() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(TestChannel.BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertEquals(TestChannel.BODY, opened.getMessage().getBody());
    }

    @Test
    void open_SealedRequest_ReturnsClockSeconds() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(TestChannel.BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertEquals(TestChannel.EPOCH_SECONDS, opened.getMessage().getTimestamp());
    }

    @Test
    void open_SealedRequest_ReturnsUuidNonce() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(TestChannel.BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertTrue(UUID_FORMAT.matcher(opened.getMessage().getNonce()).matches());
    }

    @Test
    void open_SealedRequest_RecoversMessageKey() throws GeneralSecurityException, ChannelException {
        SealedRequest request = sealer.seal(TestChannel.BODY);

        OpenedRequest opened = opener.open(request.getLine());

        assertArrayEquals(request.getMessageKey().getEncoded(), opened.getMessageKey().getEncoded());
    }

    @Test
    void open_DataBitFlipped_ThrowsChannelException() throws GeneralSecurityException {
        String tampered = TestChannel.flipBit(sealer.seal(TestChannel.BODY).getLine(), FrameCodec.DATA_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(tampered));
    }

    @Test
    void open_IvBitFlipped_ThrowsChannelException() throws GeneralSecurityException {
        String tampered = TestChannel.flipBit(sealer.seal(TestChannel.BODY).getLine(), FrameCodec.IV_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(tampered));
    }

    @Test
    void open_WrappedKeyBitFlipped_ThrowsChannelException() throws GeneralSecurityException {
        String tampered = TestChannel.flipBit(sealer.seal(TestChannel.BODY).getLine(), FrameCodec.KEY_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(tampered));
    }

    @Test
    void open_SealedForOtherProxy_ThrowsChannelException() throws GeneralSecurityException {
        RequestSealer otherSealer = new RequestSealer(TestChannel.otherKeys().getPublic(), TestChannel.cipher(),
                TestChannel.FIXED_CLOCK);
        String line = otherSealer.seal(TestChannel.BODY).getLine();

        assertThrows(ChannelException.class, () -> opener.open(line));
    }

    @Test
    void open_ResponseUsedAsRequest_ThrowsChannelException() throws GeneralSecurityException, ChannelException {
        OpenedRequest opened = opener.open(sealer.seal(TestChannel.BODY).getLine());
        String responseLine = new ResponseSealer(TestChannel.cipher()).seal(TestChannel.RESPONSE,
                opened.getMessageKey());

        assertThrows(ChannelException.class, () -> opener.open(responseLine));
    }

    @Test
    void open_NullLine_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> opener.open(null));
    }
}
