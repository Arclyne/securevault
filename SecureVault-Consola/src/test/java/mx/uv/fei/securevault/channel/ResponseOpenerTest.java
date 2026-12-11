package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;

import javax.crypto.SecretKey;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


class ResponseOpenerTest {

    private final ResponseSealer sealer = new ResponseSealer(TestChannel.cipher());
    private final ResponseOpener opener = new ResponseOpener(TestChannel.cipher());

    @Test
    void open_SealedResponse_ReturnsBody() throws GeneralSecurityException, ChannelException {
        SecretKey key = TestChannel.cipher().newKey();
        String line = sealer.seal(TestChannel.RESPONSE, key);

        String response = opener.open(line, key);

        assertEquals(TestChannel.RESPONSE, response);
    }

    @Test
    void open_OtherMessageKey_ThrowsChannelException() throws GeneralSecurityException {
        String line = sealer.seal(TestChannel.RESPONSE, TestChannel.cipher().newKey());
        SecretKey otherKey = TestChannel.cipher().newKey();

        assertThrows(ChannelException.class, () -> opener.open(line, otherKey));
    }

    @Test
    void open_RequestReflected_ThrowsChannelException() throws GeneralSecurityException {
        SealedRequest request = TestChannel.sealer().seal(TestChannel.BODY);
        JsonObject reflected = JsonParser.parseString(request.getLine()).getAsJsonObject();
        reflected.remove(FrameCodec.KEY_FIELD);

        assertThrows(ChannelException.class, () -> opener.open(reflected.toString(), request.getMessageKey()));
    }

    @Test
    void open_InvalidUtf8Response_ThrowsChannelException() throws GeneralSecurityException {
        SecretKey key = TestChannel.cipher().newKey();
        SealedData sealed = TestChannel.cipher().encrypt(key, TestChannel.INVALID_UTF8,
                ChannelAlgorithms.responseAad());
        String line = new FrameCodec().encodeResponse(sealed);

        assertThrows(ChannelException.class, () -> opener.open(line, key));
    }

    @Test
    void open_NullLine_ThrowsIllegalArgumentException() throws GeneralSecurityException {
        SecretKey key = TestChannel.cipher().newKey();

        assertThrows(IllegalArgumentException.class, () -> opener.open(null, key));
    }
}
