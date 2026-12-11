package mx.uv.fei.securevault.client.service;

import java.util.Base64;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.OrderContent;
import mx.uv.fei.securevault.client.domain.SupportingDocument;
import mx.uv.fei.securevault.client.network.RequestChannel;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.network.ServerResponse;
import mx.uv.fei.securevault.client.session.UserSession;


public final class OrderService {

    private static final String CREATE_ORDER_ACTION = "CREATE_ORDER";
    private static final String FOLIO_FIELD = "folio";
    private static final String AMOUNT_FIELD = "amount";
    private static final String BENEFICIARY_FIELD = "beneficiary";
    private static final String DESCRIPTION_FIELD = "description";
    private static final String DOCUMENTS_FIELD = "documents";
    private static final String DOCUMENT_NAME_FIELD = "name";
    private static final String DOCUMENT_CONTENT_FIELD = "content";
    private static final String SIGNATURE_FIELD = "requesterSignature";
    private static final String MESSAGE_FIELD = "message";
    private static final String ORDER_CREATED_MESSAGE = "ORDER_CREATED";
    private static final String UNCONFIRMED_MESSAGE = "El servidor no confirmó la orden.";

    private final RequestChannel connection;

    public OrderService(RequestChannel connection) {
        this.connection = connection;
    }

    public String createOrder(UserSession session, OrderContent content, byte[] signature)
            throws ServerCallException {
        JsonObject request = new JsonObject();
        request.addProperty(SessionService.ACTION_FIELD, CREATE_ORDER_ACTION);
        request.addProperty(SessionService.TOKEN_FIELD, session.getToken());
        request.addProperty(FOLIO_FIELD, content.getFolio());
        request.addProperty(AMOUNT_FIELD, content.getAmountText());
        request.addProperty(BENEFICIARY_FIELD, content.getBeneficiary());
        request.addProperty(DESCRIPTION_FIELD, content.getDescription());
        request.add(DOCUMENTS_FIELD, documentsOf(content.getDocument()));
        request.addProperty(SIGNATURE_FIELD, Base64.getEncoder().encodeToString(signature));

        return confirmedFolio(connection.call(request), content.getFolio());
    }

    private static JsonArray documentsOf(SupportingDocument document) {
        JsonObject entry = new JsonObject();
        entry.addProperty(DOCUMENT_NAME_FIELD, document.getFileName());
        entry.addProperty(DOCUMENT_CONTENT_FIELD, Base64.getEncoder().encodeToString(document.getContent()));
        JsonArray documents = new JsonArray();
        documents.add(entry);

        return documents;
    }

    private static String confirmedFolio(JsonObject data, String sentFolio) throws ServerCallException {
        boolean created = ORDER_CREATED_MESSAGE.equals(ServerResponse.textOf(data, MESSAGE_FIELD));
        if (!created || !sentFolio.equals(ServerResponse.textOf(data, FOLIO_FIELD))) {
            throw new ServerCallException(ServerCallException.NO_CODE, UNCONFIRMED_MESSAGE);
        }

        return sentFolio;
    }
}
