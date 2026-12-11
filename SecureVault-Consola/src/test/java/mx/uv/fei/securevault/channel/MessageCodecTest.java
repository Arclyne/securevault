package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


class MessageCodecTest {

    private static final String BODY = "{\"action\":\"PING\",\"note\":\"año\"}";

    private final MessageCodec codec = new MessageCodec();

    @Test
    void decode_EncodedMessage_KeepsBody() throws ChannelException {
        byte[] encoded = codec.encode(new ChannelMessage(1L, "nonce", BODY));

        ChannelMessage decoded = codec.decode(encoded);

        assertEquals(BODY, decoded.getBody());
    }

    @Test
    void decode_TimestampAsText_ThrowsChannelException() {
        byte[] plaintext = "{\"timestamp\":\"1\",\"nonce\":\"n\",\"body\":\"{}\"}".getBytes(StandardCharsets.UTF_8);

        assertThrows(ChannelException.class, () -> codec.decode(plaintext));
    }

    @Test
    void decode_FractionalTimestamp_ThrowsChannelException() {
        byte[] plaintext = "{\"timestamp\":1.5,\"nonce\":\"n\",\"body\":\"{}\"}".getBytes(StandardCharsets.UTF_8);

        assertThrows(ChannelException.class, () -> codec.decode(plaintext));
    }

    @Test
    void decode_BodyAsObject_ThrowsChannelException() {
        byte[] plaintext = "{\"timestamp\":1,\"nonce\":\"n\",\"body\":{}}".getBytes(StandardCharsets.UTF_8);

        assertThrows(ChannelException.class, () -> codec.decode(plaintext));
    }

    @Test
    void decode_InvalidUtf8_ThrowsChannelException() {
        byte[] plaintext = {(byte) 0xC3, (byte) 0x28};

        assertThrows(ChannelException.class, () -> codec.decode(plaintext));
    }
}
