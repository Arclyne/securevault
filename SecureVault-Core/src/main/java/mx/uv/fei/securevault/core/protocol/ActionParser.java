package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;


public final class ActionParser {

    public static final String ACTION_FIELD = "action";

    public Action parse(String body) throws RequestRejectedException {
        JsonObject request = readObject(body);
        JsonElement field = request.get(ACTION_FIELD);
        if (field == null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isString()) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, "Falta el campo " + ACTION_FIELD);
        }

        return Action.fromProtocolValue(field.getAsString())
                .orElseThrow(() -> new RequestRejectedException(ErrorCategory.INVALID_INPUT, "Acción desconocida"));
    }

    private JsonObject readObject(String body) throws RequestRejectedException {
        JsonElement element;
        try {
            element = JsonParser.parseString(body);
        } catch (JsonParseException e) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, "La petición no es JSON válido", e);
        }
        if (!element.isJsonObject()) {
            throw new RequestRejectedException(ErrorCategory.INVALID_INPUT, "La petición no es un objeto JSON");
        }

        return element.getAsJsonObject();
    }
}
