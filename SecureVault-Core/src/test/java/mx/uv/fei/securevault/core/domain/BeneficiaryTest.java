package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class BeneficiaryTest {

    private static final String NAME_WITH_ACCENTS = "Jos\u00e9 P\u00e9rez";
    private static final String DECOMPOSED_ACCENTS = "Jose\u0301 Pe\u0301rez";
    private static final String WITH_VERTICAL_BAR = "Jos\u00e9|P\u00e9rez";
    private static final String COMPANY = "P\u00e9rez y Asociados, S.A. de C.V.";
    private static final String HYPHENATED = "Ana-Mar\u00eda";
    private static final String THREE_LETTERS = "Ana";
    private static final String TWO_LETTERS = "Al";
    private static final String LONGEST = "A" + new String(new char[99]).replace("\0", "a");
    private static final String TOO_LONG = "A" + new String(new char[100]).replace("\0", "a");
    private static final int MAX_LETTERS = 100;
    private static final String HUNDRED_DECOMPOSED = new String(new char[MAX_LETTERS]).replace("\0", "e\u0301");
    private static final String HUNDRED_ONE_DECOMPOSED = HUNDRED_DECOMPOSED + "e\u0301";

    @Test
    public void of_NameWithAccents_KeepsValue() {
        assertEquals(NAME_WITH_ACCENTS, Beneficiary.of(NAME_WITH_ACCENTS).getValue());
    }

    @Test
    public void of_DecomposedAccents_StoresComposedForm() {
        assertEquals(NAME_WITH_ACCENTS, Beneficiary.of(DECOMPOSED_ACCENTS).getValue());
    }

    @Test
    public void of_VerticalBar_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of(WITH_VERTICAL_BAR));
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

    @Test
    public void of_HundredDecomposedLetters_KeepsHundredCharacters() {
        assertEquals(MAX_LETTERS, Beneficiary.of(HUNDRED_DECOMPOSED).getValue().length());
    }

    @Test
    public void of_HundredOneDecomposedLetters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of(HUNDRED_ONE_DECOMPOSED));
    }

    @Test
    public void of_MarkWithoutComposedForm_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Q\u0301uito"));
    }

    @Test
    public void of_TwoMarksOnOneLetter_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Jose\u0301\u0301 P"));
    }

    @Test
    public void of_AngstromSign_StoresLetterWithRing() {
        assertEquals("\u00C5ngel", Beneficiary.of("\u212Bngel").getValue());
    }

    @Test
    public void of_WindowsNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Jos\u00e9\r\nP\u00e9rez"));
    }

    @Test
    public void of_InvisibleFiller_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("A\u3164\u3164"));
    }

    @Test
    public void of_FillerBetweenNames_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Jos\u00e9\u3164P\u00e9rez"));
    }

    @Test
    public void of_ClickLetterLikeSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Beneficiary.of("Jos\u00e9\u01C0P\u00e9rez"));
    }
}
