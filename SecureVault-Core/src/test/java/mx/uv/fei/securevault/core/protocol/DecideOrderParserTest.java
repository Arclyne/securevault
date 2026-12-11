package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Base64;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.order.TestDecisions;
import mx.uv.fei.securevault.core.order.TestOrders;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class DecideOrderParserTest {

    private static final String VALID_CODE = "123456";
    private static final String FIVE_DIGIT_CODE = "12345";
    private static final String SEVEN_DIGIT_CODE = "1234567";
    private static final String MALFORMED_DECIDED_AT = "2026-12-11 17:05:00";
    private static final String NON_CANONICAL_SIGNATURE = "QUJD=";
    private static final int NUMERIC_CODE = 123456;
    private static final String SIGNATURE = Base64.getEncoder().encodeToString(new byte[OrderSignature.MIN_BYTES]);
    private static final String SHORT_SIGNATURE =
            Base64.getEncoder().encodeToString(new byte[OrderSignature.MIN_BYTES - 1]);

    private final DecideOrderParser parser = new DecideOrderParser();
    private JsonObject request;

    @BeforeEach
    public void createRequest() {
        request = new JsonObject();
        request.addProperty(CreateOrderParser.FOLIO_FIELD, TestOrders.FOLIO);
        request.addProperty(DecideOrderParser.DECISION_FIELD, Decision.APPROVE.getProtocolValue());
        request.addProperty(DecideOrderParser.DECIDED_AT_FIELD, TestDecisions.DECIDED_AT);
        request.addProperty(DecideOrderParser.TOTP_CODE_FIELD, VALID_CODE);
        request.addProperty(DecideOrderParser.SIGNATURE_FIELD, SIGNATURE);
    }

    @Test
    public void parse_ValidRequest_ReadsFolio() throws Exception {
        assertEquals(Folio.of(TestOrders.FOLIO), parser.parse(request).getDecision().getFolio());
    }

    @Test
    public void parse_ValidRequest_ReadsDecision() throws Exception {
        assertEquals(Decision.APPROVE, parser.parse(request).getDecision().getTerms().getDecision());
    }

    @Test
    public void parse_ValidRequest_ReadsDecidedAt() throws Exception {
        assertEquals(TestDecisions.DECIDED_AT, parser.parse(request).getDecision().getTerms().getDecidedAt().getValue());
    }

    @Test
    public void parse_MissingFolio_RejectsAsInvalidInput() {
        request.remove(CreateOrderParser.FOLIO_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void parse_MalformedDecidedAt_RejectsAsInvalidInput() {
        request.addProperty(DecideOrderParser.DECIDED_AT_FIELD, MALFORMED_DECIDED_AT);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void parse_NonCanonicalSignature_RejectsAsInvalidInput() {
        request.addProperty(DecideOrderParser.SIGNATURE_FIELD, NON_CANONICAL_SIGNATURE);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void parse_ShortSignature_RejectsAsInvalidInput() {
        request.addProperty(DecideOrderParser.SIGNATURE_FIELD, SHORT_SIGNATURE);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void parse_FiveDigitCode_RejectsAsInvalidInput() {
        request.addProperty(DecideOrderParser.TOTP_CODE_FIELD, FIVE_DIGIT_CODE);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void parse_SevenDigitCode_RejectsAsInvalidInput() {
        request.addProperty(DecideOrderParser.TOTP_CODE_FIELD, SEVEN_DIGIT_CODE);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void parse_NumericCode_RejectsAsInvalidInput() {
        request.addProperty(DecideOrderParser.TOTP_CODE_FIELD, NUMERIC_CODE);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    private ErrorCategory categoryOf(JsonObject target) {
        return assertThrows(RequestRejectedException.class, () -> parser.parse(target)).getCategory();
    }
}
