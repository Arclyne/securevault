package mx.uv.fei.securevault.core.session;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;

import org.junit.jupiter.api.Test;


public class SessionTokenTest {

    private static final String SIMPLE_TOKEN = "aGVhZA.cGF5bG9hZA.c2lnbg";
    private static final String TOKEN_TAIL = ".b.c";
    private static final char FILLER = 'a';
    private static final String TWO_PARTS = "aGVhZA.cGF5bG9hZA";
    private static final String FOUR_PARTS = "aGVhZA.cGF5bG9hZA.c2lnbg.ZXh0cmE";
    private static final String EMPTY_SIGNATURE = "aGVhZA.cGF5bG9hZA.";
    private static final String EMPTY_HEADER = ".cGF5bG9hZA.c2lnbg";
    private static final String PADDED_SIGNATURE = "aGVhZA.cGF5bG9hZA.c2lnbg==";
    private static final String STANDARD_ALPHABET = "aGVh+A.cGF5/G9hZA.c2lnbg";
    private static final String TRAILING_SPACE = "aGVhZA.cGF5bG9hZA.c2lnbg ";
    private static final String SIGNATURE = "c2lnbg";
    private static final String SIGNED_PART = "aGVhZA.cGF5bG9hZA";

    @Test
    public void parse_WellFormedValue_KeepsValue() throws Exception {
        assertEquals(SIMPLE_TOKEN, SessionToken.parse(SIMPLE_TOKEN).getValue());
    }

    @Test
    public void parse_WellFormedValue_SplitsSignature() throws Exception {
        assertEquals(SIGNATURE, SessionToken.parse(SIMPLE_TOKEN).getSignature());
    }

    @Test
    public void parse_WellFormedValue_SignsHeaderAndPayload() throws Exception {
        assertEquals(SIGNED_PART, SessionToken.parse(SIMPLE_TOKEN).getSignedPart());
    }

    @Test
    public void parse_ValueAtMaxLength_IsAccepted() throws Exception {
        String value = tokenOfLength(SessionToken.MAX_LENGTH);

        assertEquals(value, SessionToken.parse(value).getValue());
    }

    @Test
    public void parse_ValueOneOverMaxLength_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(tokenOfLength(SessionToken.MAX_LENGTH + 1)));
    }

    @Test
    public void parse_TwoParts_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(TWO_PARTS));
    }

    @Test
    public void parse_FourParts_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(FOUR_PARTS));
    }

    @Test
    public void parse_EmptySignature_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(EMPTY_SIGNATURE));
    }

    @Test
    public void parse_EmptyHeader_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(EMPTY_HEADER));
    }

    @Test
    public void parse_PaddedSignature_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(PADDED_SIGNATURE));
    }

    @Test
    public void parse_StandardBase64Alphabet_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(STANDARD_ALPHABET));
    }

    @Test
    public void parse_TrailingSpace_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(TRAILING_SPACE));
    }

    private static SessionProblem problemOf(String value) {
        InvalidSessionException rejection = assertThrows(InvalidSessionException.class,
                () -> SessionToken.parse(value));

        return rejection.getFailure().getProblem();
    }

    private static String tokenOfLength(int length) {
        char[] header = new char[length - TOKEN_TAIL.length()];
        Arrays.fill(header, FILLER);

        return new String(header) + TOKEN_TAIL;
    }
}
