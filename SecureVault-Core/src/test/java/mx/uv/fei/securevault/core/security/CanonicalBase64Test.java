package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


public class CanonicalBase64Test {

    private static final String ENCODED_ABC = "YWJj";
    private static final byte[] ABC = "abc".getBytes(StandardCharsets.US_ASCII);
    private static final String MISSING_PADDING = "YWI";
    private static final String NON_ZERO_TRAILING_BITS = "YWJ=";
    private static final String WITH_SPACE = "YW Jj";
    private static final String WITH_TRAILING_NEWLINE = "YWJj\n";
    private static final String URL_SAFE_ALPHABET = "-_-_";
    private static final int EMPTY_LENGTH = 0;

    @Test
    public void decode_CanonicalText_ReturnsBytes() {
        assertArrayEquals(ABC, CanonicalBase64.decode(ENCODED_ABC));
    }

    @Test
    public void decode_EmptyText_ReturnsNoBytes() {
        assertEquals(EMPTY_LENGTH, CanonicalBase64.decode("").length);
    }

    @Test
    public void decode_MissingPadding_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> CanonicalBase64.decode(MISSING_PADDING));
    }

    @Test
    public void decode_NonZeroTrailingBits_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> CanonicalBase64.decode(NON_ZERO_TRAILING_BITS));
    }

    @Test
    public void decode_Space_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> CanonicalBase64.decode(WITH_SPACE));
    }

    @Test
    public void decode_TrailingNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> CanonicalBase64.decode(WITH_TRAILING_NEWLINE));
    }

    @Test
    public void decode_UrlSafeAlphabet_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> CanonicalBase64.decode(URL_SAFE_ALPHABET));
    }

    @Test
    public void decode_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> CanonicalBase64.decode(null));
    }
}
