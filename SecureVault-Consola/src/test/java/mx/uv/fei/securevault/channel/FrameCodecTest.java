package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


class FrameCodecTest {

    private static final String NON_CANONICAL_DATA = "AAB=";

    private final FrameCodec codec = new FrameCodec();
    private String validLine;

    @BeforeEach
    void setUp() throws GeneralSecurityException {
        validLine = new RequestSealer(TestChannel.proxyKeys().getPublic(), TestChannel.cipher(), Clock.systemUTC())
                .seal("{}").getLine();
    }

    @Test
    void decodeRequest_ShortWrappedKey_ThrowsChannelException() {
        String line = TestChannel.withField(validLine, FrameCodec.KEY_FIELD,
                Base64.getEncoder().encodeToString(new byte[ChannelAlgorithms.WRAPPED_KEY_BYTES - 1]));

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_ShortIv_ThrowsChannelException() {
        String line = TestChannel.withField(validLine, FrameCodec.IV_FIELD,
                Base64.getEncoder().encodeToString(new byte[ChannelAlgorithms.IV_BYTES - 1]));

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_DataWithLeftoverBits_ThrowsChannelException() {
        String line = TestChannel.withField(validLine, FrameCodec.DATA_FIELD, NON_CANONICAL_DATA);

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_EmptyData_ThrowsChannelException() {
        String line = TestChannel.withField(validLine, FrameCodec.DATA_FIELD, "");

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_DataNotBase64_ThrowsChannelException() {
        String line = TestChannel.withField(validLine, FrameCodec.DATA_FIELD, "not*base64");

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_MissingKey_ThrowsChannelException() {
        String line = TestChannel.withoutField(validLine, FrameCodec.KEY_FIELD);

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_NotJson_ThrowsChannelException() {
        assertThrows(ChannelException.class, () -> codec.decodeRequest("{key:"));
    }

    @Test
    void decodeRequest_JsonArray_ThrowsChannelException() {
        assertThrows(ChannelException.class, () -> codec.decodeRequest("[]"));
    }
}
