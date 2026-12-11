package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


class FrameCodecTest {

    private static final String NON_CANONICAL_DATA = "AAB=";
    private static final String NOT_BASE64 = "not*base64";
    private static final String TRUNCATED_JSON = "{key:";
    private static final String JSON_ARRAY = "[]";

    private final FrameCodec codec = new FrameCodec();
    private String validLine;

    @BeforeEach
    void setUp() throws GeneralSecurityException {
        validLine = TestChannel.sealer().seal(TestChannel.EMPTY_JSON_OBJECT).getLine();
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
        String line = TestChannel.withField(validLine, FrameCodec.DATA_FIELD, NOT_BASE64);

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_MissingKey_ThrowsChannelException() {
        String line = TestChannel.withoutField(validLine, FrameCodec.KEY_FIELD);

        assertThrows(ChannelException.class, () -> codec.decodeRequest(line));
    }

    @Test
    void decodeRequest_NotJson_ThrowsChannelException() {
        assertThrows(ChannelException.class, () -> codec.decodeRequest(TRUNCATED_JSON));
    }

    @Test
    void decodeRequest_JsonArray_ThrowsChannelException() {
        assertThrows(ChannelException.class, () -> codec.decodeRequest(JSON_ARRAY));
    }
}
