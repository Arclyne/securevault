package mx.uv.fei.securevault.client.network;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;


public final class ServerResponse {

    private static final String STATUS_FIELD = "status";
    private static final String DATA_FIELD = "data";
    private static final String CODE_FIELD = "code";
    private static final String TRACE_ID_FIELD = "traceId";
    private static final String OK_STATUS = "OK";
    private static final String UNREADABLE_MESSAGE = "El servidor respondió algo que no se pudo leer.";
    private static final String REJECTED_MESSAGE = "El servidor rechazó la petición (código %d, folio %s).";
    private static final String UNKNOWN_TRACE = "sin folio";

    private ServerResponse() {
    }

    public static JsonObject dataOf(String response) throws ServerCallException {
        JsonObject json = parse(response);
        if (!OK_STATUS.equals(textOf(json, STATUS_FIELD))) {
            throw rejection(json);
        }
        JsonElement data = json.get(DATA_FIELD);
        if (data == null || !data.isJsonObject()) {
            throw new ServerCallException(ServerCallException.NO_CODE, UNREADABLE_MESSAGE);
        }

        return data.getAsJsonObject();
    }

    private static JsonObject parse(String response) throws ServerCallException {
        JsonElement element;
        try {
            element = JsonParser.parseString(response);
        } catch (JsonParseException e) {
            throw new ServerCallException(UNREADABLE_MESSAGE, e);
        }
        if (element == null || !element.isJsonObject()) {
            throw new ServerCallException(ServerCallException.NO_CODE, UNREADABLE_MESSAGE);
        }

        return element.getAsJsonObject();
    }

    private static ServerCallException rejection(JsonObject json) {
        int code = ServerCallException.NO_CODE;
        JsonElement codeElement = json.get(CODE_FIELD);
        if (codeElement != null && codeElement.isJsonPrimitive() && codeElement.getAsJsonPrimitive().isNumber()) {
            code = codeElement.getAsInt();
        }
        String traceId = textOf(json, TRACE_ID_FIELD);

        return new ServerCallException(code,
                String.format(REJECTED_MESSAGE, code, traceId == null ? UNKNOWN_TRACE : traceId));
    }

    public static String textOf(JsonObject json, String field) {
        JsonElement element = json.get(field);
        String text = null;
        if (element != null && element.isJsonPrimitive() && element.getAsJsonPrimitive().isString()) {
            text = element.getAsString();
        }

        return text;
    }
}
