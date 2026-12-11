package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class DescriptionTest {

    private static final String WITH_NEWLINE = "Pago de factura 12\nmarzo";
    private static final String WITH_PUNCTUATION = "Pago: renta (marzo/abril); 50% no";
    private static final String STARTS_WITH_DIGIT = "12 pagos";
    private static final String FIVE_CHARACTERS = "Pagos";
    private static final String FOUR_CHARACTERS = "Pago";
    private static final String LONGEST = "P" + new String(new char[499]).replace("\0", "a");
    private static final String TOO_LONG = "P" + new String(new char[500]).replace("\0", "a");

    @Test
    public void of_TextWithNewline_KeepsValue() {
        assertEquals(WITH_NEWLINE, Description.of(WITH_NEWLINE).getValue());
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
    public void of_CarriageReturn_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("Pago\r\nmarzo"));
    }

    @Test
    public void of_AngleBracket_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of("Pago <b>"));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Description.of(null));
    }
}
