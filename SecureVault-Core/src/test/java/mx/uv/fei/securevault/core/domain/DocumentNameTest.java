package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class DocumentNameTest {

    private static final String SIMPLE = "factura.pdf";
    private static final String WITH_ACCENTS_AND_SPACES = "Recibo P\u00e9rez (1).pdf";
    private static final String EXTENSION = ".pdf";
    private static final int LONGEST_STEM = 96;
    private static final String LETTER = "a";
    private static final String SUPPLEMENTARY_LETTER = "\uD835\uDC00";
    private static final String LONGEST = repeated(LETTER, LONGEST_STEM) + EXTENSION;
    private static final String TOO_LONG = repeated(LETTER, LONGEST_STEM + 1) + EXTENSION;
    private static final String LONGEST_SUPPLEMENTARY = repeated(SUPPLEMENTARY_LETTER, LONGEST_STEM) + EXTENSION;
    private static final String TOO_LONG_SUPPLEMENTARY = repeated(SUPPLEMENTARY_LETTER, LONGEST_STEM + 1) + EXTENSION;
    private static final String DECOMPOSED_ACCENT = "Pe\u0301rez.pdf";

    private static String repeated(String text, int times) {
        return new String(new char[times]).replace("\0", text);
    }

    @Test
    public void of_SimpleName_KeepsValue() {
        assertEquals(SIMPLE, DocumentName.of(SIMPLE).getValue());
    }

    @Test
    public void of_AccentsAndSpaces_KeepsValue() {
        assertEquals(WITH_ACCENTS_AND_SPACES, DocumentName.of(WITH_ACCENTS_AND_SPACES).getValue());
    }

    @Test
    public void of_HundredCharacters_KeepsValue() {
        assertEquals(LONGEST, DocumentName.of(LONGEST).getValue());
    }

    @Test
    public void of_HundredOneCharacters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(TOO_LONG));
    }

    @Test
    public void of_Empty_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(""));
    }

    @Test
    public void of_Slash_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("docs/factura.pdf"));
    }

    @Test
    public void of_Backslash_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("docs\\factura.pdf"));
    }

    @Test
    public void of_DotDot_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(".."));
    }

    @Test
    public void of_LeadingDot_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(".factura.pdf"));
    }

    @Test
    public void of_TrailingDot_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura."));
    }

    @Test
    public void of_LeadingSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(" factura.pdf"));
    }

    @Test
    public void of_TrailingSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura.pdf "));
    }

    @Test
    public void of_Colon_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("c:factura.pdf"));
    }

    @Test
    public void of_Asterisk_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura*.pdf"));
    }

    @Test
    public void of_Tab_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\t.pdf"));
    }

    @Test
    public void of_RightToLeftOverride_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u202Efdp.exe"));
    }

    @Test
    public void of_HundredSupplementaryCharacters_KeepsValue() {
        assertEquals(LONGEST_SUPPLEMENTARY, DocumentName.of(LONGEST_SUPPLEMENTARY).getValue());
    }

    @Test
    public void of_HundredOneSupplementaryCharacters_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(TOO_LONG_SUPPLEMENTARY));
    }

    @Test
    public void of_DecomposedAccent_KeepsValue() {
        assertEquals(DECOMPOSED_ACCENT, DocumentName.of(DECOMPOSED_ACCENT).getValue());
    }

    @Test
    public void of_QuestionMark_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura?.pdf"));
    }

    @Test
    public void of_Quote_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\".pdf"));
    }

    @Test
    public void of_LessThan_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura<.pdf"));
    }

    @Test
    public void of_GreaterThan_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura>.pdf"));
    }

    @Test
    public void of_Pipe_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura|.pdf"));
    }

    @Test
    public void of_NullCharacter_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u0000.pdf"));
    }

    @Test
    public void of_LineSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u2028.pdf"));
    }

    @Test
    public void of_ParagraphSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u2029.pdf"));
    }

    @Test
    public void of_TrailingNoBreakSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura.pdf\u00A0"));
    }

    @Test
    public void of_InnerNoBreakSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u00A0marzo.pdf"));
    }

    @Test
    public void of_IdeographicSpace_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u3000.pdf"));
    }

    @Test
    public void of_HangulFiller_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("\u3164factura.pdf"));
    }

    @Test
    public void of_HalfwidthHangulFiller_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\uFFA0.pdf"));
    }

    @Test
    public void of_HangulChoseongFiller_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u115F.pdf"));
    }

    @Test
    public void of_HangulJungseongFiller_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u1160.pdf"));
    }

    @Test
    public void of_GraphemeJoiner_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u034F.pdf"));
    }

    @Test
    public void of_VariationSelector_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\uFE0F.pdf"));
    }

    @Test
    public void of_FirstVariationSelector_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\uFE00.pdf"));
    }

    @Test
    public void of_ZeroWidthJoiner_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of("factura\u200D.pdf"));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> DocumentName.of(null));
    }
}
