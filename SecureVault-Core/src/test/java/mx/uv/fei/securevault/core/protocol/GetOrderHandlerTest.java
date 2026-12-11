package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.Locale;

import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class GetOrderHandlerTest {

    private static final String SOURCE_IP = "192.168.10.30";
    private static final String UNKNOWN_FOLIO = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final int NUMERIC_FOLIO = 42;

    private FakeOrderCatalog catalog;
    private GetOrderHandler handler;
    private RequestContext context;

    @BeforeEach
    public void createHandler() throws Exception {
        catalog = new FakeOrderCatalog();
        catalog.addOrder(TestOrders.opened());
        handler = new GetOrderHandler(catalog);
        context = new RequestContext(SOURCE_IP, TestSessions.authorizerClaims(ISSUED_AT));
    }

    @Test
    public void handle_StoredOrder_ReturnsFolio() throws Exception {
        assertEquals(TestOrders.FOLIO, fixedPayload().get(CreateOrderParser.FOLIO_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsRequester() throws Exception {
        assertEquals(TestOrders.REQUESTER, fixedPayload().get(ListPendingOrdersHandler.REQUESTER_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsStatus() throws Exception {
        assertEquals(OrderStatus.PENDING.getDatabaseValue(),
                fixedPayload().get(GetOrderHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsAmount() throws Exception {
        assertEquals(Amount.of(TestOrders.AMOUNT).getValue(),
                fixedPayload().get(CreateOrderParser.AMOUNT_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsBeneficiary() throws Exception {
        assertEquals(TestOrders.BENEFICIARY, fixedPayload().get(CreateOrderParser.BENEFICIARY_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsDescription() throws Exception {
        assertEquals(TestOrders.DESCRIPTION, fixedPayload().get(CreateOrderParser.DESCRIPTION_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsCreatedAt() throws Exception {
        assertEquals(TestOrders.CREATED_AT,
                fixedPayload().get(ListPendingOrdersHandler.CREATED_AT_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsDocumentName() throws Exception {
        assertEquals(TestDocuments.PDF_NAME, firstDocument().get(CreateOrderParser.NAME_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsDocumentHash() throws Exception {
        assertEquals(TestDocuments.pdf().getHash().getValue(),
                firstDocument().get(GetOrderHandler.HASH_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsDocumentContent() throws Exception {
        String content = firstDocument().get(CreateOrderParser.CONTENT_FIELD).getAsString();

        assertArrayEquals(TestDocuments.pdfContent(), Base64.getDecoder().decode(content));
    }

    @Test
    public void handle_StoredOrder_ReturnsRequesterSignature() throws Exception {
        assertEquals(TestOrders.FIXED_SIGNATURE, fixedPayload().get(CreateOrderParser.SIGNATURE_FIELD).getAsString());
    }

    @Test
    public void handle_StoredOrder_ReturnsRequesterPublicKey() throws Exception {
        String key = fixedPayload().get(GetOrderHandler.PUBLIC_KEY_FIELD).getAsString();

        assertArrayEquals(TestOrders.certificateKey().getEncoded(), Base64.getDecoder().decode(key));
    }

    @Test
    public void handle_AnyFolio_AsksCatalogForIt() throws Exception {
        handler.handle(requestFor(TestOrders.FOLIO), context);

        assertEquals(Collections.singletonList(TestOrders.FOLIO), catalog.getRequestedFolios());
    }

    @Test
    public void handle_UnknownFolio_ThrowsInvalidInput() {
        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(requestFor(UNKNOWN_FOLIO)).getCategory());
    }

    @Test
    public void handle_MissingFolio_ThrowsInvalidInput() {
        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(new JsonObject()).getCategory());
    }

    @Test
    public void handle_NumericFolio_ThrowsInvalidInput() {
        JsonObject request = new JsonObject();
        request.addProperty(CreateOrderParser.FOLIO_FIELD, NUMERIC_FOLIO);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(request).getCategory());
    }

    @Test
    public void handle_ObjectFolio_ThrowsInvalidInput() {
        JsonObject request = new JsonObject();
        request.add(CreateOrderParser.FOLIO_FIELD, new JsonObject());

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(request).getCategory());
    }

    @Test
    public void handle_NullFolio_ThrowsInvalidInput() {
        JsonObject request = new JsonObject();
        request.add(CreateOrderParser.FOLIO_FIELD, JsonNull.INSTANCE);

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(request).getCategory());
    }

    @Test
    public void handle_UppercaseFolio_ThrowsInvalidInput() {
        JsonObject request = requestFor(TestOrders.FOLIO.toUpperCase(Locale.ROOT));

        assertEquals(ErrorCategory.INVALID_INPUT, rejectionOf(request).getCategory());
    }

    @Test
    public void handle_UppercaseFolio_DoesNotQueryCatalog() {
        rejectionOf(requestFor(TestOrders.FOLIO.toUpperCase(Locale.ROOT)));

        assertEquals(Collections.emptyList(), catalog.getRequestedFolios());
    }

    @Test
    public void handle_TamperedOrder_ThrowsIntegrity() {
        catalog.reportTampering(new OrderTamperedException(TestOrders.FOLIO, OrderTampering.INVALID_SIGNATURE));

        assertEquals(ErrorCategory.INTEGRITY, rejectionOf(requestFor(TestOrders.FOLIO)).getCategory());
    }

    @Test
    public void handle_TamperedOrder_ReportsTampering() {
        catalog.reportTampering(new OrderTamperedException(TestOrders.FOLIO, OrderTampering.INVALID_SIGNATURE));

        TamperedOrderException rejection = assertThrows(TamperedOrderException.class,
                () -> handler.handle(requestFor(TestOrders.FOLIO), context));

        assertEquals(OrderTampering.INVALID_SIGNATURE, rejection.getReport().getTampering());
    }

    @Test
    public void handle_DatabaseDown_ThrowsInternal() {
        catalog.breakDatabase();

        assertEquals(ErrorCategory.INTERNAL, rejectionOf(requestFor(TestOrders.FOLIO)).getCategory());
    }

    @Test
    public void handle_WithoutSession_ThrowsInternal() {
        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> handler.handle(requestFor(TestOrders.FOLIO), new RequestContext(SOURCE_IP)));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    private JsonObject fixedPayload() throws Exception {
        return handler.handle(requestFor(TestOrders.FOLIO), context);
    }

    private JsonObject firstDocument() throws Exception {
        return fixedPayload().getAsJsonArray(CreateOrderParser.DOCUMENTS_FIELD).get(0).getAsJsonObject();
    }

    private RequestRejectedException rejectionOf(JsonObject request) {
        return assertThrows(RequestRejectedException.class, () -> handler.handle(request, context));
    }

    private static JsonObject requestFor(String folio) {
        JsonObject request = new JsonObject();
        request.addProperty(ActionParser.ACTION_FIELD, Action.GET_ORDER.getProtocolValue());
        request.addProperty(CreateOrderParser.FOLIO_FIELD, folio);

        return request;
    }
}
