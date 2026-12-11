package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Base64;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.order.TestOrders;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class CreateOrderParserTest {

    private static final OrderTimestamp CREATED_AT = OrderTimestamp.of(TestOrders.CREATED_AT);
    private static final String OTHER_CREATED_AT = "2030-01-01T00:00:00.000Z";
    private static final String DECOMPOSED_BENEFICIARY = "Jose\u0301 Pe\u0301rez";
    private static final String WINDOWS_DESCRIPTION = "Pago de factura 12\r\nmarzo";
    private static final int AMOUNT_AS_NUMBER = 1500;
    private static final int FIRST = 0;
    private static final String NOT_AN_OBJECT = "factura.pdf";
    private static final String UPPERCASE_FOLIO = "3F2B8C1E-5A7D-4E2F-9B1C-0D6E8F4A2C71";
    private static final String BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final int LAST_CHARACTER_BEFORE_PADDING = 3;
    private static final String PADDED_SIGNATURE =
            Base64.getEncoder().encodeToString(new byte[OrderSignature.MIN_BYTES]);
    private static final String SHORT_SIGNATURE = "QUJD";
    private static final String SECOND_NAME = "segunda.pdf";
    private static final String THIRD_NAME = "tercera.pdf";
    private static final String FOURTH_NAME = "cuarta.pdf";

    private final CreateOrderParser parser = new CreateOrderParser();
    private JsonObject request;

    @BeforeEach
    public void createRequest() {
        request = TestOrderRequests.fixedVector();
    }

    @Test
    public void parse_ValidRequest_ReadsFolio() throws Exception {
        assertEquals(Folio.of(TestOrders.FOLIO), parser.parse(request, CREATED_AT).getOrder().getFolio());
    }

    @Test
    public void parse_ValidRequest_ReadsSignature() throws Exception {
        assertArrayEquals(TestOrders.fixedSignature().getBytes(),
                parser.parse(request, CREATED_AT).getSignature().getBytes());
    }

    @Test
    public void parse_ValidRequest_ReadsDocumentContent() throws Exception {
        assertArrayEquals(TestDocuments.pdfContent(),
                parser.parse(request, CREATED_AT).getOrder().getDocuments().asList().get(FIRST).getContent());
    }

    @Test
    public void parse_ValidRequest_UsesGivenCreatedAt() throws Exception {
        assertEquals(TestOrders.CREATED_AT, parser.parse(request, CREATED_AT).getOrder().getCreatedAt().getValue());
    }

    @Test
    public void parse_RequestWithCreatedAt_IgnoresIt() throws Exception {
        request.addProperty(ListPendingOrdersHandler.CREATED_AT_FIELD, OTHER_CREATED_AT);

        assertEquals(TestOrders.CREATED_AT, parser.parse(request, CREATED_AT).getOrder().getCreatedAt().getValue());
    }

    @Test
    public void parse_DecomposedBeneficiary_ReturnsComposed() throws Exception {
        request.addProperty(CreateOrderParser.BENEFICIARY_FIELD, DECOMPOSED_BENEFICIARY);

        assertEquals(TestOrders.BENEFICIARY, parser.parse(request, CREATED_AT).getOrder().getBeneficiary().getValue());
    }

    @Test
    public void parse_WindowsNewlineDescription_ReturnsLineFeed() throws Exception {
        request.addProperty(CreateOrderParser.DESCRIPTION_FIELD, WINDOWS_DESCRIPTION);

        assertEquals(TestOrders.DESCRIPTION, parser.parse(request, CREATED_AT).getOrder().getDescription().getValue());
    }

    @Test
    public void parse_MissingFolio_ThrowsInvalidInput() {
        request.remove(CreateOrderParser.FOLIO_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_MissingAmount_ThrowsInvalidInput() {
        request.remove(CreateOrderParser.AMOUNT_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_AmountAsNumber_ThrowsInvalidInput() {
        request.addProperty(CreateOrderParser.AMOUNT_FIELD, AMOUNT_AS_NUMBER);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_MissingBeneficiary_ThrowsInvalidInput() {
        request.remove(CreateOrderParser.BENEFICIARY_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_MissingDescription_ThrowsInvalidInput() {
        request.remove(CreateOrderParser.DESCRIPTION_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_MissingSignature_ThrowsInvalidInput() {
        request.remove(CreateOrderParser.SIGNATURE_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_ShortSignature_ThrowsInvalidInput() {
        request.addProperty(CreateOrderParser.SIGNATURE_FIELD, SHORT_SIGNATURE);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_NonCanonicalSignature_ThrowsInvalidInput() {
        request.addProperty(CreateOrderParser.SIGNATURE_FIELD, withUnusedBitSet(PADDED_SIGNATURE));

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_UppercaseFolio_ThrowsInvalidInput() {
        request.addProperty(CreateOrderParser.FOLIO_FIELD, UPPERCASE_FOLIO);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_MissingDocuments_ThrowsInvalidInput() {
        request.remove(CreateOrderParser.DOCUMENTS_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_DocumentsAsObject_ThrowsInvalidInput() {
        request.add(CreateOrderParser.DOCUMENTS_FIELD, new JsonObject());

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_NoDocuments_ThrowsInvalidInput() {
        request.add(CreateOrderParser.DOCUMENTS_FIELD, new JsonArray());

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_FourDocuments_ThrowsInvalidInput() {
        JsonArray documents = request.getAsJsonArray(CreateOrderParser.DOCUMENTS_FIELD);
        documents.add(TestOrderRequests.documentFor(SECOND_NAME, TestDocuments.pdfContent()));
        documents.add(TestOrderRequests.documentFor(THIRD_NAME, TestDocuments.pdfContent()));
        documents.add(TestOrderRequests.documentFor(FOURTH_NAME, TestDocuments.pdfContent()));

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_DocumentAsText_ThrowsInvalidInput() {
        request.getAsJsonArray(CreateOrderParser.DOCUMENTS_FIELD).set(FIRST, new JsonPrimitive(NOT_AN_OBJECT));

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_DocumentWithoutName_ThrowsInvalidInput() {
        firstDocument().remove(CreateOrderParser.NAME_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_DocumentWithoutContent_ThrowsInvalidInput() {
        firstDocument().remove(CreateOrderParser.CONTENT_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    @Test
    public void parse_NonCanonicalContent_ThrowsInvalidInput() {
        String content = Base64.getEncoder().encodeToString(TestDocuments.pdfContent());
        firstDocument().addProperty(CreateOrderParser.CONTENT_FIELD, withUnusedBitSet(content));

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionCategory());
    }

    private static String withUnusedBitSet(String canonical) {
        char[] characters = canonical.toCharArray();
        int position = characters.length - LAST_CHARACTER_BEFORE_PADDING;
        characters[position] = BASE64_ALPHABET.charAt(BASE64_ALPHABET.indexOf(characters[position]) + 1);

        return new String(characters);
    }

    private JsonObject firstDocument() {
        return request.getAsJsonArray(CreateOrderParser.DOCUMENTS_FIELD).get(FIRST).getAsJsonObject();
    }

    private ErrorCategory rejectionCategory() {
        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> parser.parse(request, CREATED_AT));

        return rejection.getCategory();
    }
}
