package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


public class DocumentHashTest {

    private static final byte[] ABC = "abc".getBytes(StandardCharsets.US_ASCII);
    private static final String ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private static final String EMPTY_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private static final String UPPERCASE_DIGEST = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    private static final String SHORT_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a";

    @Test
    public void digestOf_Abc_MatchesKnownDigest() {
        assertEquals(ABC_DIGEST, DocumentHash.digestOf(ABC).getValue());
    }

    @Test
    public void digestOf_Empty_MatchesKnownDigest() {
        assertEquals(EMPTY_DIGEST, DocumentHash.digestOf(new byte[0]).getValue());
    }

    @Test
    public void of_LowercaseDigest_KeepsValue() {
        assertEquals(ABC_DIGEST, DocumentHash.of(ABC_DIGEST).getValue());
    }

    @Test
    public void of_UppercaseDigest_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentHash.of(UPPERCASE_DIGEST));
    }

    @Test
    public void of_ShortDigest_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentHash.of(SHORT_DIGEST));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentHash.of(null));
    }

    @Test
    public void equals_SameDigest_ReturnsTrue() {
        assertEquals(DocumentHash.digestOf(ABC), DocumentHash.of(ABC_DIGEST));
    }

    @Test
    public void equals_OtherDigest_ReturnsFalse() {
        assertNotEquals(DocumentHash.of(ABC_DIGEST), DocumentHash.of(EMPTY_DIGEST));
    }

    @Test
    public void equals_Null_ReturnsFalse() {
        assertFalse(DocumentHash.of(ABC_DIGEST).equals(null));
    }

    @Test
    public void equals_OtherType_ReturnsFalse() {
        assertFalse(DocumentHash.of(ABC_DIGEST).equals(ABC_DIGEST));
    }

    @Test
    public void hashCode_SameDigest_IsEqual() {
        assertEquals(DocumentHash.of(ABC_DIGEST).hashCode(), DocumentHash.digestOf(ABC).hashCode());
    }

    @Test
    public void hashCode_OtherDigest_Differs() {
        assertNotEquals(DocumentHash.of(ABC_DIGEST).hashCode(), DocumentHash.of(EMPTY_DIGEST).hashCode());
    }

    @Test
    public void toString_Digest_ReturnsValue() {
        assertEquals(ABC_DIGEST, DocumentHash.of(ABC_DIGEST).toString());
    }
}
