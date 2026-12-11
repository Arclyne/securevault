package mx.uv.fei.securevault.core.protocol;


import java.util.Base64;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.order.NewOrder;
import mx.uv.fei.securevault.core.order.TestOrders;


final class TestOrderRequests {

    private TestOrderRequests() {
    }

    static JsonObject fixedVector() {
        return requestFor(TestOrders.fixedVector().getOrder(), TestOrders.FIXED_SIGNATURE);
    }

    static JsonObject requestFor(NewOrder order, String signature) {
        JsonObject request = new JsonObject();
        request.addProperty(ActionParser.ACTION_FIELD, Action.CREATE_ORDER.getProtocolValue());
        request.addProperty(CreateOrderParser.FOLIO_FIELD, order.getFolio().getValue());
        request.addProperty(CreateOrderParser.AMOUNT_FIELD, TestOrders.AMOUNT);
        request.addProperty(CreateOrderParser.BENEFICIARY_FIELD, order.getBeneficiary().getValue());
        request.addProperty(CreateOrderParser.DESCRIPTION_FIELD, order.getDescription().getValue());
        request.addProperty(CreateOrderParser.CREATED_AT_FIELD, order.getCreatedAt().getValue());
        JsonArray documents = new JsonArray();
        for (SupportingDocument document : order.getDocuments().asList()) {
            documents.add(documentFor(document.getName().getValue(), document.getContent()));
        }
        request.add(CreateOrderParser.DOCUMENTS_FIELD, documents);
        request.addProperty(CreateOrderParser.SIGNATURE_FIELD, signature);

        return request;
    }

    static JsonObject documentFor(String name, byte[] content) {
        JsonObject document = new JsonObject();
        document.addProperty(CreateOrderParser.NAME_FIELD, name);
        document.addProperty(CreateOrderParser.CONTENT_FIELD, Base64.getEncoder().encodeToString(content));

        return document;
    }
}
