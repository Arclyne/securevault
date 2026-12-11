package mx.uv.fei.securevault.client.service;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrder;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.network.ServerResponse;


final class OrderJsonReader {

    static final String FOLIO_FIELD = "folio";
    private static final String ORDERS_FIELD = "orders";
    private static final String SKIPPED_FIELD = "skipped";
    private static final String REQUESTER_FIELD = "requester";
    private static final String AMOUNT_FIELD = "amount";
    private static final String CREATED_AT_FIELD = "createdAt";
    private static final String STATUS_FIELD = "status";
    private static final String BENEFICIARY_FIELD = "beneficiary";
    private static final String DESCRIPTION_FIELD = "description";
    private static final String DOCUMENTS_FIELD = "documents";
    private static final String NAME_FIELD = "name";
    private static final String HASH_FIELD = "hash";
    private static final String CONTENT_FIELD = "content";
    private static final String SIGNATURE_FIELD = "requesterSignature";
    private static final String PUBLIC_KEY_FIELD = "requesterPublicKey";
    private static final int MAX_DOCUMENTS = 3;
    private static final String INCOMPLETE_MESSAGE = "El servidor devolvió una orden incompleta.";

    private OrderJsonReader() {
    }

    static PendingOrderList pendingOf(JsonObject data) throws ServerCallException {
        List<PendingOrder> orders = new ArrayList<>();
        for (JsonElement element : arrayOf(data, ORDERS_FIELD)) {
            JsonObject order = objectOf(element);
            orders.add(new PendingOrder(required(order, FOLIO_FIELD), required(order, REQUESTER_FIELD),
                    required(order, AMOUNT_FIELD), required(order, CREATED_AT_FIELD)));
        }

        return new PendingOrderList(orders, skippedOf(data));
    }

    static OrderDetail detailOf(JsonObject data) throws ServerCallException {
        return new OrderDetail(required(data, FOLIO_FIELD), required(data, REQUESTER_FIELD),
                required(data, STATUS_FIELD), required(data, AMOUNT_FIELD), required(data, BENEFICIARY_FIELD),
                required(data, DESCRIPTION_FIELD), required(data, CREATED_AT_FIELD), documentsOf(data),
                decoded(data, SIGNATURE_FIELD), decoded(data, PUBLIC_KEY_FIELD));
    }

    private static List<ReceivedDocument> documentsOf(JsonObject data) throws ServerCallException {
        JsonArray array = arrayOf(data, DOCUMENTS_FIELD);
        if (array.size() == 0 || array.size() > MAX_DOCUMENTS) {
            throw incomplete();
        }
        List<ReceivedDocument> documents = new ArrayList<>();
        for (JsonElement element : array) {
            JsonObject document = objectOf(element);
            documents.add(new ReceivedDocument(required(document, NAME_FIELD), required(document, HASH_FIELD),
                    decoded(document, CONTENT_FIELD)));
        }

        return documents;
    }

    private static int skippedOf(JsonObject data) throws ServerCallException {
        JsonElement skipped = data.get(SKIPPED_FIELD);
        if (skipped == null || !skipped.isJsonPrimitive() || !skipped.getAsJsonPrimitive().isNumber()) {
            throw incomplete();
        }

        return skipped.getAsInt();
    }

    private static JsonArray arrayOf(JsonObject data, String field) throws ServerCallException {
        JsonElement element = data.get(field);
        if (element == null || !element.isJsonArray()) {
            throw incomplete();
        }

        return element.getAsJsonArray();
    }

    private static JsonObject objectOf(JsonElement element) throws ServerCallException {
        if (!element.isJsonObject()) {
            throw incomplete();
        }

        return element.getAsJsonObject();
    }

    private static String required(JsonObject json, String field) throws ServerCallException {
        String text = ServerResponse.textOf(json, field);
        if (text == null) {
            throw incomplete();
        }

        return text;
    }

    private static byte[] decoded(JsonObject json, String field) throws ServerCallException {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(required(json, field));
        } catch (IllegalArgumentException e) {
            throw new ServerCallException(INCOMPLETE_MESSAGE, e);
        }

        return bytes;
    }

    private static ServerCallException incomplete() {
        return new ServerCallException(ServerCallException.NO_CODE, INCOMPLETE_MESSAGE);
    }
}
