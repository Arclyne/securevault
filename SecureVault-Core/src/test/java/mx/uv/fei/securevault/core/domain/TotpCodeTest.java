package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class TotpCodeTest {

    private static final String SIX_DIGITS = "081804";
    private static final String FIVE_DIGITS = "81804";
    private static final String SEVEN_DIGITS = "0818040";
    private static final String LETTERS = "08180a";
    private static final String ARABIC_INDIC_DIGITS = "٠٨١٨٠٤";
    private static final String TRAILING_NEWLINE = "081804\n";

    @Test
    public void of_SixDigits_KeepsValue() {
        TotpCode code = TotpCode.of(SIX_DIGITS);

        assertEquals(SIX_DIGITS, code.getValue());
    }

    @Test
    public void of_FiveDigits_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> TotpCode.of(FIVE_DIGITS));
    }

    @Test
    public void of_SevenDigits_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> TotpCode.of(SEVEN_DIGITS));
    }

    @Test
    public void of_Letter_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> TotpCode.of(LETTERS));
    }

    @Test
    public void of_ArabicIndicDigits_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> TotpCode.of(ARABIC_INDIC_DIGITS));
    }

    @Test
    public void of_TrailingNewline_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> TotpCode.of(TRAILING_NEWLINE));
    }

    @Test
    public void of_Null_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> TotpCode.of(null));
    }
}
