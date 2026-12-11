package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;


public final class ActionParser {

    public static final String ACTION_FIELD = "action";
    private static final String MISSING_FIELD_MESSAGE = "Missing field: ";
    private static final String UNKNOWN_ACTION_MESSAGE = "Unknown action";
    private static final String INVALID_JSON_MESSAGE = "Request body is not valid JSON";
    private static final String NOT_OBJECT_MESSAGE = "Request body is not a JSON object";

    public ActionRequest parse(String body) throws RequestRejectedException {
        JsonObject request = readObject(body);
        JsonElement field = request.get(ACTION_FIELD);
        if (field == null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isString()) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, MISSING_FIELD_MESSAGE + ACTION_FIELD);
        }

        Action action = Action.fromProtocolValue(field.getAsString())
                .orElseThrow(() -> new RequestRejectedException(ErrorCategory.INVALID_INPUT, UNKNOWN_ACTION_MESSAGE));

        return new ActionRequest(action, request);
    }

    private JsonObject readObject(String body) throws RequestRejectedException {
        JsonElement element;
        try {
            element = JsonParser.parseString(body);
        } catch (JsonParseException e) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, INVALID_JSON_MESSAGE, e);
        }
        if (!element.isJsonObject()) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, NOT_OBJECT_MESSAGE);
        }

        return element.getAsJsonObject();
    }
}
