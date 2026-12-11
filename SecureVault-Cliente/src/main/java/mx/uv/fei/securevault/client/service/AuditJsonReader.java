package mx.uv.fei.securevault.client.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.AuditEntry;
import mx.uv.fei.securevault.client.domain.AuditedOrder;
import mx.uv.fei.securevault.client.domain.IntegrityReport;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.network.ServerResponse;


final class AuditJsonReader {

    private static final String ENTRIES_FIELD = "entries";
    private static final String ID_FIELD = "id";
    private static final String TIMESTAMP_FIELD = "timestamp";
    private static final String USER_FIELD = "user";
    private static final String SOURCE_IP_FIELD = "sourceIp";
    private static final String ACTION_FIELD = "action";
    private static final String RESULT_FIELD = "result";
    private static final String DETAIL_FIELD = "detail";
    private static final String PREVIOUS_HASH_FIELD = "previousHash";
    private static final String CURRENT_HASH_FIELD = "currentHash";
    private static final String CHAIN_FIELD = "chain";
    private static final String STATUS_FIELD = "status";
    private static final String CONSISTENT_FIELD = "consistent";
    private static final String BROKEN_ENTRY_FIELD = "brokenEntryId";
    private static final String RECORDED_FIELD = "recorded";
    private static final String ORDERS_FIELD = "orders";
    private static final String RECORDED_ORDERS_FIELD = "recordedOrders";
    private static final String FOLIO_FIELD = "folio";
    private static final String VERDICT_FIELD = "verdict";
    private static final String REASON_FIELD = "reason";
    private static final String CORRECT_VERDICT = "CORRECTA";
    private static final String INCOMPLETE_ANSWER_MESSAGE = "El servidor devolvió una respuesta de auditoría incompleta.";

    private AuditJsonReader() {
    }

    static List<AuditEntry> entriesOf(JsonObject data) throws ServerCallException {
        List<AuditEntry> entries = new ArrayList<>();
        for (JsonObject entry : objectsIn(data, ENTRIES_FIELD)) {
            entries.add(entryOf(entry));
        }

        return entries;
    }

    static IntegrityReport reportOf(JsonObject data) throws ServerCallException {
        JsonObject chain = objectOf(data, CHAIN_FIELD);
        List<AuditedOrder> orders = new ArrayList<>();
        for (JsonObject order : objectsIn(data, ORDERS_FIELD)) {
            orders.add(orderOf(order));
        }

        return new IntegrityReport(requiredText(chain, STATUS_FIELD), requiredBoolean(chain, CONSISTENT_FIELD),
                optionalNumber(chain, BROKEN_ENTRY_FIELD), orders, requiredBoolean(chain, RECORDED_FIELD),
                requiredNumber(data, RECORDED_ORDERS_FIELD));
    }

    private static AuditEntry entryOf(JsonObject entry) throws ServerCallException {
        return new AuditEntry(requiredNumber(entry, ID_FIELD), requiredText(entry, TIMESTAMP_FIELD),
                ServerResponse.textOf(entry, USER_FIELD), ServerResponse.textOf(entry, SOURCE_IP_FIELD),
                requiredText(entry, ACTION_FIELD), requiredText(entry, RESULT_FIELD),
                ServerResponse.textOf(entry, DETAIL_FIELD), requiredText(entry, PREVIOUS_HASH_FIELD),
                requiredText(entry, CURRENT_HASH_FIELD));
    }

    private static AuditedOrder orderOf(JsonObject order) throws ServerCallException {
        return new AuditedOrder(requiredNumber(order, ID_FIELD), ServerResponse.textOf(order, FOLIO_FIELD),
                CORRECT_VERDICT.equals(requiredText(order, VERDICT_FIELD)),
                ServerResponse.textOf(order, REASON_FIELD));
    }

    private static List<JsonObject> objectsIn(JsonObject data, String field) throws ServerCallException {
        JsonElement element = data.get(field);
        if (element == null || !element.isJsonArray()) {
            throw incomplete();
        }
        List<JsonObject> objects = new ArrayList<>();
        for (JsonElement item : (JsonArray) element) {
            if (!item.isJsonObject()) {
                throw incomplete();
            }
            objects.add(item.getAsJsonObject());
        }

        return objects;
    }

    private static JsonObject objectOf(JsonObject data, String field) throws ServerCallException {
        JsonElement element = data.get(field);
        if (element == null || !element.isJsonObject()) {
            throw incomplete();
        }

        return element.getAsJsonObject();
    }

    private static String requiredText(JsonObject json, String field) throws ServerCallException {
        String text = ServerResponse.textOf(json, field);
        if (text == null) {
            throw incomplete();
        }

        return text;
    }

    private static boolean requiredBoolean(JsonObject json, String field) throws ServerCallException {
        JsonElement element = json.get(field);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isBoolean()) {
            throw incomplete();
        }

        return element.getAsBoolean();
    }

    private static long requiredNumber(JsonObject json, String field) throws ServerCallException {
        return optionalNumber(json, field).orElseThrow(AuditJsonReader::incomplete);
    }

    private static Optional<Long> optionalNumber(JsonObject json, String field) throws ServerCallException {
        JsonElement element = json.get(field);
        Optional<Long> number = Optional.empty();
        if (element != null && !element.isJsonNull()) {
            number = Optional.of(wholeNumberOf(element));
        }

        return number;
    }

    private static long wholeNumberOf(JsonElement element) throws ServerCallException {
        if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
            throw incomplete();
        }
        try {
            return element.getAsBigDecimal().longValueExact();
        } catch (ArithmeticException e) {
            throw new ServerCallException(INCOMPLETE_ANSWER_MESSAGE, e);
        }
    }

    private static ServerCallException incomplete() {
        return new ServerCallException(ServerCallException.NO_CODE, INCOMPLETE_ANSWER_MESSAGE);
    }
}
