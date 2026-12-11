package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonElement;
import com.google.gson.JsonObject;


final class JsonFields {

    private static final String MISSING_TEXT_MESSAGE = "Missing text field: ";

    private JsonFields() {
    }

    static String text(JsonObject object, String field) {
        JsonElement element = object.get(field);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()) {
            throw new IllegalArgumentException(MISSING_TEXT_MESSAGE + field);
        }

        return element.getAsString();
    }
}
