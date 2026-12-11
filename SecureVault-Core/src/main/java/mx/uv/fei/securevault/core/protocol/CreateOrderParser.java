package mx.uv.fei.securevault.core.protocol;


import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.DocumentName;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.order.NewOrder;
import mx.uv.fei.securevault.core.order.SignedOrder;
import mx.uv.fei.securevault.core.security.CanonicalBase64;


public final class CreateOrderParser {

    public static final String FOLIO_FIELD = "folio";
    public static final String AMOUNT_FIELD = "amount";
    public static final String BENEFICIARY_FIELD = "beneficiary";
    public static final String DESCRIPTION_FIELD = "description";
    public static final String CREATED_AT_FIELD = "createdAt";
    public static final String DOCUMENTS_FIELD = "documents";
    public static final String NAME_FIELD = "name";
    public static final String CONTENT_FIELD = "content";
    public static final String SIGNATURE_FIELD = "requesterSignature";
    private static final String MISSING_TEXT_MESSAGE = "Missing text field: ";
    private static final String MISSING_DOCUMENTS_MESSAGE = "Documents must be a JSON array";
    private static final String DOCUMENT_NOT_OBJECT_MESSAGE = "Each document must be a JSON object";

    public SignedOrder parse(JsonObject request) throws RequestRejectedException {
        SignedOrder order;
        try {
            NewOrder newOrder = new NewOrder(Folio.of(text(request, FOLIO_FIELD)),
                    Amount.of(text(request, AMOUNT_FIELD)), Beneficiary.of(text(request, BENEFICIARY_FIELD)),
                    Description.of(text(request, DESCRIPTION_FIELD)),
                    OrderTimestamp.of(text(request, CREATED_AT_FIELD)), documentsOf(request));
            order = new SignedOrder(newOrder,
                    OrderSignature.of(CanonicalBase64.decode(text(request, SIGNATURE_FIELD))));
        } catch (IllegalArgumentException e) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, e.getMessage(), e);
        }

        return order;
    }

    private static SupportingDocuments documentsOf(JsonObject request) {
        JsonElement element = request.get(DOCUMENTS_FIELD);
        if (element == null || !element.isJsonArray()) {
            throw new IllegalArgumentException(MISSING_DOCUMENTS_MESSAGE);
        }
        List<SupportingDocument> documents = new ArrayList<>();
        for (JsonElement item : element.getAsJsonArray()) {
            documents.add(documentOf(item));
        }

        return SupportingDocuments.of(documents);
    }

    private static SupportingDocument documentOf(JsonElement item) {
        if (!item.isJsonObject()) {
            throw new IllegalArgumentException(DOCUMENT_NOT_OBJECT_MESSAGE);
        }
        JsonObject document = item.getAsJsonObject();

        return SupportingDocument.of(DocumentName.of(text(document, NAME_FIELD)),
                CanonicalBase64.decode(text(document, CONTENT_FIELD)));
    }

    private static String text(JsonObject object, String field) {
        JsonElement element = object.get(field);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) {
            throw new IllegalArgumentException(MISSING_TEXT_MESSAGE + field);
        }

        return element.getAsString();
    }
}
