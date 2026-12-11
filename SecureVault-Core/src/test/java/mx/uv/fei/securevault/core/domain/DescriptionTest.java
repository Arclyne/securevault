package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class DescriptionTest {

    private static final String WITH_NEWLINE = "Pago de factura 12\nmarzo";
    private static final String WITH_WINDOWS_NEWLINE = "Pago de factura 12\r\nmarzo";
    private static final String WITH_CARRIAGE_RETURN = "Pago de factura 12\rmarzo";
    private static final String COMPOSED_ACCENTS = "Pago a Jos\u00e9 P\u00e9rez";
    private static final String DECOMPOSED_ACCENTS = "Pago a Jose\u0301 Pe\u0301rez";
    private static final String WITH_VERTICAL_BAR = "Pago de factura|marzo";
    private static final String WITH_PUNCTUATION = "Pago: renta (marzo/abril); 50% no";
    private static final String STARTS_WITH_DIGIT = "12 pagos";
    private static final String FIVE_CHARACTERS = "Pagos";
    private static final String FOUR_CHARACTERS = "Pago";
    private static final String LONGEST = "P" + new String(new char[499]).replace("\0", "a");
    private static final String TOO_LONG = "P" + new String(new char[500]).replace("\0", "a");
    private static final int MAX_CHARACTERS = 500;
    private static final String LONGEST_DECOMPOSED = new String(new char[MAX_CHARACTERS]).replace("\0", "e\u0301");
    private static final String TOO_LONG_DECOMPOSED = LONGEST_DECOMPOSED + "e\u0301";

    @Test
    public void of_TextWithNewline_KeepsValue() {
        assertEquals(WITH_NEWLINE, Description.of(WITH_NEWLINE).getValue());
    }

    @Test
    public void of_WindowsNewline_StoresUnixNewline() {
        assertEquals(WITH_NEWLINE, Description.of(WITH_WINDOWS_NEWLINE).getValue());
    }

    @Test
    public void of_LoneCarriageReturn_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(WITH_CARRIAGE_RETURN));
    }

    @Test
    public void of_DecomposedAccents_StoresComposedForm() {
        assertEquals(COMPOSED_ACCENTS, Description.of(DECOMPOSED_ACCENTS).getValue());
    }

    @Test
    public void of_VerticalBar_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(WITH_VERTICAL_BAR));
    }

    @Test
    public void of_StartsWithDigit_KeepsValue() {
        assertEquals(STARTS_WITH_DIGIT, Description.of(STARTS_WITH_DIGIT).getValue());
    }

    @Test
    public void of_FiveCharacters_KeepsValue() {
        assertEquals(FIVE_CHARACTERS, Description.of(FIVE_CHARACTERS).getValue());
    }

    @Test
    public void of_FourCharacters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(FOUR_CHARACTERS));
    }

    @Test
    public void of_FiveHundredCharacters_KeepsValue() {
        assertEquals(LONGEST, Description.of(LONGEST).getValue());
    }

    @Test
    public void of_FiveHundredOneCharacters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(TOO_LONG));
    }

    @Test
    public void of_PercentSign_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(WITH_PUNCTUATION));
    }

    @Test
    public void of_LeadingSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(" Pagos"));
    }

    @Test
    public void of_LeadingNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("\nPagos"));
    }

    @Test
    public void of_AngleBracket_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("Pago <b>"));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(null));
    }

    @Test
    public void of_LongestDecomposedText_KeepsFiveHundredCharacters() {
        assertEquals(MAX_CHARACTERS, Description.of(LONGEST_DECOMPOSED).getValue().length());
    }

    @Test
    public void of_DecomposedTextOverLimit_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(TOO_LONG_DECOMPOSED));
    }

    @Test
    public void of_CarriageReturnBeforeWindowsNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("Pago de factura 12\r\r\nmarzo"));
    }

    @Test
    public void of_NewlineBeforeCarriageReturn_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("Pago de factura 12\n\rmarzo"));
    }

    @Test
    public void of_InvisibleFillers_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("a\u3164\u3164\u3164\u3164"));
    }

    @Test
    public void of_ModifierApostrophe_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("Pago a O\u02BCHara"));
    }

    @Test
    public void of_AngstromSign_StoresLetterWithRing() {
        assertEquals("Pago a \u00C5ngel", Description.of("Pago a \u212Bngel").getValue());
    }
}
