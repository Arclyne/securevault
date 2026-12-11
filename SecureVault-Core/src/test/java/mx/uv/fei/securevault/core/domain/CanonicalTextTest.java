package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;

import org.junit.jupiter.api.Test;


public class CanonicalTextTest {

    private static final String COMPOSED = "Jos\u00e9";
    private static final String DECOMPOSED = "Jose\u0301";
    private static final String LONGEST = new String(new char[CanonicalText.MAX_RAW_LENGTH]).replace("\0", "a");
    private static final String TOO_LONG = LONGEST + "a";
    private static final String ANGSTROM_SIGN = "\u212Bngel";
    private static final String RING_LETTER = "\u00C5ngel";
    private static final String FEMININE_ORDINAL = "2\u00AA quincena";

    @Test
    public void of_DecomposedAccent_ReturnsComposed() {
        assertEquals(Optional.of(COMPOSED), CanonicalText.of(DECOMPOSED));
    }

    @Test
    public void of_AngstromSign_ReturnsLetterWithRing() {
        assertEquals(Optional.of(RING_LETTER), CanonicalText.of(ANGSTROM_SIGN));
    }

    @Test
    public void of_LongestRawText_ReturnsIt() {
        assertEquals(Optional.of(LONGEST), CanonicalText.of(LONGEST));
    }

    @Test
    public void of_RawTextOverLimit_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of(TOO_LONG));
    }

    @Test
    public void of_Null_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of(null));
    }

    @Test
    public void of_HangulFiller_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("A\u3164B"));
    }

    @Test
    public void of_HalfwidthHangulFiller_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("A\uFFA0B"));
    }

    @Test
    public void of_ChoseongFiller_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("A\u115FB"));
    }

    @Test
    public void of_JungseongFiller_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("A\u1160B"));
    }

    @Test
    public void of_ModifierApostrophe_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("O\u02BCHara"));
    }

    @Test
    public void of_DentalClick_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("A\u01C0B"));
    }

    @Test
    public void of_RetroflexClick_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("A\u01C3B"));
    }

    @Test
    public void of_LetterBeforeClicks_ReturnsIt() {
        assertEquals(Optional.of("A\u01BFB"), CanonicalText.of("A\u01BFB"));
    }

    @Test
    public void of_LetterAfterClicks_ReturnsIt() {
        assertEquals(Optional.of("A\u01C4B"), CanonicalText.of("A\u01C4B"));
    }

    @Test
    public void of_Ligature_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("o\uFB00ice"));
    }

    @Test
    public void of_FullwidthLetter_ReturnsEmpty() {
        assertEquals(Optional.empty(), CanonicalText.of("\uFF21na"));
    }

    @Test
    public void of_FeminineOrdinal_ReturnsIt() {
        assertEquals(Optional.of(FEMININE_ORDINAL), CanonicalText.of(FEMININE_ORDINAL));
    }

    @Test
    public void normalize_DecomposedAccent_ReturnsComposed() {
        assertEquals(COMPOSED, CanonicalText.normalize(DECOMPOSED));
    }
}
