package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Optional;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.order.NewOrder;
import mx.uv.fei.securevault.core.order.OpenedOrder;
import mx.uv.fei.securevault.core.order.OrderCatalog;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class GetOrderHandler implements ActionHandler {

    public static final String STATUS_FIELD = "status";
    public static final String HASH_FIELD = "hash";
    public static final String PUBLIC_KEY_FIELD = "requesterPublicKey";
    private static final String MISSING_SESSION_MESSAGE = "Order details reached the handler without a session";
    private static final String ORDER_NOT_FOUND_MESSAGE = "No order has the requested folio";
    private static final String READ_FAILED_MESSAGE = "Order could not be read";
    private static final Base64.Encoder ENCODER = Base64.getEncoder();

    private final OrderCatalog catalog;

    public GetOrderHandler(OrderCatalog catalog) {
        this.catalog = catalog;
    }

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) throws RequestRejectedException {
        SessionClaims session = context.getSession().orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INTERNAL, MISSING_SESSION_MESSAGE));
        OpenedOrder order = find(folioOf(request), session).orElseThrow(
                () -> new RequestRejectedException(ErrorCategory.INVALID_INPUT, ORDER_NOT_FOUND_MESSAGE));

        return toJson(order);
    }

    private static Folio folioOf(JsonObject request) throws RequestRejectedException {
        Folio folio;
        try {
            folio = Folio.of(JsonFields.text(request, CreateOrderParser.FOLIO_FIELD));
        } catch (IllegalArgumentException e) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, e.getMessage(), e);
        }

        return folio;
    }

    private Optional<OpenedOrder> find(Folio folio, SessionClaims session) throws RequestRejectedException {
        Optional<OpenedOrder> order;
        try {
            order = catalog.find(folio);
        } catch (OrderTamperedException e) {
            throw new TamperedOrderException(session, e);
        } catch (SQLException | GeneralSecurityException e) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, READ_FAILED_MESSAGE, e);
        }

        return order;
    }

    private static JsonObject toJson(OpenedOrder opened) {
        NewOrder order = opened.getOrder();
        JsonObject payload = new JsonObject();
        payload.addProperty(CreateOrderParser.FOLIO_FIELD, order.getFolio().getValue());
        payload.addProperty(ListPendingOrdersHandler.REQUESTER_FIELD, opened.getRequester().getValue());
        payload.addProperty(STATUS_FIELD, opened.getStatus().getDatabaseValue());
        payload.addProperty(CreateOrderParser.AMOUNT_FIELD, order.getAmount().getValue());
        payload.addProperty(CreateOrderParser.BENEFICIARY_FIELD, order.getBeneficiary().getValue());
        payload.addProperty(CreateOrderParser.DESCRIPTION_FIELD, order.getDescription().getValue());
        payload.addProperty(ListPendingOrdersHandler.CREATED_AT_FIELD, order.getCreatedAt().getValue());
        payload.add(CreateOrderParser.DOCUMENTS_FIELD, documentsOf(order.getDocuments()));
        payload.addProperty(CreateOrderParser.SIGNATURE_FIELD,
                ENCODER.encodeToString(opened.getSignature().getBytes()));
        payload.addProperty(PUBLIC_KEY_FIELD, ENCODER.encodeToString(opened.getRequesterKey()));

        return payload;
    }

    private static JsonArray documentsOf(SupportingDocuments documents) {
        JsonArray array = new JsonArray();
        for (SupportingDocument document : documents.asList()) {
            JsonObject item = new JsonObject();
            item.addProperty(CreateOrderParser.NAME_FIELD, document.getName().getValue());
            item.addProperty(HASH_FIELD, document.getHash().getValue());
            item.addProperty(CreateOrderParser.CONTENT_FIELD, ENCODER.encodeToString(document.getContent()));
            array.add(item);
        }

        return array;
    }
}
