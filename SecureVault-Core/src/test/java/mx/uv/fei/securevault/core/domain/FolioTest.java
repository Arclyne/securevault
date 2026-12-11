package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class FolioTest {

    private static final String VALID_FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String OTHER_FOLIO = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    private static final String UPPERCASE_FOLIO = "3F2B8C1E-5A7D-4E2F-9B1C-0D6E8F4A2C71";
    private static final String ONE_UPPERCASE_LETTER = "3F2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String WITHOUT_HYPHENS = "3f2b8c1e5a7d4e2f9b1c0d6e8f4a2c71";
    private static final String WITH_BRACES = "{3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71}";
    private static final String WITH_TRAILING_NEWLINE = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71\n";
    private static final String NON_HEX = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c7g";
    private static final String SHORT_GROUP = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c7";

    @Test
    public void of_LowercaseUuid_KeepsValue() {
        assertEquals(VALID_FOLIO, Folio.of(VALID_FOLIO).getValue());
    }

    @Test
    public void of_UppercaseUuid_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(UPPERCASE_FOLIO));
    }

    @Test
    public void of_OneUppercaseLetter_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(ONE_UPPERCASE_LETTER));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(null));
    }

    @Test
    public void of_WithoutHyphens_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(WITHOUT_HYPHENS));
    }

    @Test
    public void of_WithBraces_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(WITH_BRACES));
    }

    @Test
    public void of_TrailingNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(WITH_TRAILING_NEWLINE));
    }

    @Test
    public void of_NonHexDigit_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(NON_HEX));
    }

    @Test
    public void of_ShortLastGroup_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Folio.of(SHORT_GROUP));
    }

    @Test
    public void equals_SameValue_ReturnsTrue() {
        assertEquals(Folio.of(VALID_FOLIO), Folio.of(VALID_FOLIO));
    }

    @Test
    public void equals_OtherValue_ReturnsFalse() {
        assertNotEquals(Folio.of(VALID_FOLIO), Folio.of(OTHER_FOLIO));
    }

    @Test
    public void equals_Null_ReturnsFalse() {
        assertFalse(Folio.of(VALID_FOLIO).equals(null));
    }

    @Test
    public void equals_OtherType_ReturnsFalse() {
        assertFalse(Folio.of(VALID_FOLIO).equals(VALID_FOLIO));
    }

    @Test
    public void hashCode_SameValue_IsEqual() {
        assertEquals(Folio.of(VALID_FOLIO).hashCode(), Folio.of(VALID_FOLIO).hashCode());
    }

    @Test
    public void hashCode_OtherValue_Differs() {
        assertNotEquals(Folio.of(VALID_FOLIO).hashCode(), Folio.of(OTHER_FOLIO).hashCode());
    }

    @Test
    public void toString_Folio_ReturnsValue() {
        assertEquals(VALID_FOLIO, Folio.of(VALID_FOLIO).toString());
    }
}
