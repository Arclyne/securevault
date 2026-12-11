package mx.uv.fei.securevault.core.provisioning;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;

import mx.uv.fei.securevault.core.security.TestTotp;
import org.junit.jupiter.api.Test;


public class Base32Test {

    private static final String RFC_SECRET_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @Test
    public void encode_Empty_ReturnsEmpty() {
        assertEquals("", encodeText(""));
    }

    @Test
    public void encode_OneByte_ReturnsTwoCharacters() {
        assertEquals("MY", encodeText("f"));
    }

    @Test
    public void encode_TwoBytes_ReturnsFourCharacters() {
        assertEquals("MZXQ", encodeText("fo"));
    }

    @Test
    public void encode_ThreeBytes_ReturnsFiveCharacters() {
        assertEquals("MZXW6", encodeText("foo"));
    }

    @Test
    public void encode_FourBytes_ReturnsSevenCharacters() {
        assertEquals("MZXW6YQ", encodeText("foob"));
    }

    @Test
    public void encode_FiveBytes_ReturnsEightCharacters() {
        assertEquals("MZXW6YTB", encodeText("fooba"));
    }

    @Test
    public void encode_SixBytes_ReturnsTenCharacters() {
        assertEquals("MZXW6YTBOI", encodeText("foobar"));
    }

    @Test
    public void encode_RfcTotpSecret_ReturnsKnownSecret() {
        assertEquals(RFC_SECRET_BASE32, Base32.encode(TestTotp.secret()));
    }

    private static String encodeText(String text) {
        return Base32.encode(text.getBytes(StandardCharsets.US_ASCII));
    }
}
