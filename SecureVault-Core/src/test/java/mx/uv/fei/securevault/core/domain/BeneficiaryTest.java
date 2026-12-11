package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class BeneficiaryTest {

    private static final String NAME_WITH_ACCENTS = "Jos\u00e9 P\u00e9rez";
    private static final String COMPANY = "P\u00e9rez y Asociados, S.A. de C.V.";
    private static final String HYPHENATED = "Ana-Mar\u00eda";
    private static final String THREE_LETTERS = "Ana";
    private static final String TWO_LETTERS = "Al";
    private static final String LONGEST = "A" + new String(new char[99]).replace("\0", "a");
    private static final String TOO_LONG = "A" + new String(new char[100]).replace("\0", "a");

    @Test
    public void of_NameWithAccents_KeepsValue() {
        assertEquals(NAME_WITH_ACCENTS, Beneficiary.of(NAME_WITH_ACCENTS).getValue());
    }

    @Test
    public void of_CompanyPunctuation_KeepsValue() {
        assertEquals(COMPANY, Beneficiary.of(COMPANY).getValue());
    }

    @Test
    public void of_Hyphen_KeepsValue() {
        assertEquals(HYPHENATED, Beneficiary.of(HYPHENATED).getValue());
    }

    @Test
    public void of_ThreeLetters_KeepsValue() {
        assertEquals(THREE_LETTERS, Beneficiary.of(THREE_LETTERS).getValue());
    }

    @Test
    public void of_TwoLetters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of(TWO_LETTERS));
    }

    @Test
    public void of_HundredCharacters_KeepsValue() {
        assertEquals(LONGEST, Beneficiary.of(LONGEST).getValue());
    }

    @Test
    public void of_HundredOneCharacters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of(TOO_LONG));
    }

    @Test
    public void of_LeadingSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of(" Ana"));
    }

    @Test
    public void of_Digit_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Ana 2"));
    }

    @Test
    public void of_Newline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Ana\nLopez"));
    }

    @Test
    public void of_AngleBracket_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Ana<b>"));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of(null));
    }
}
