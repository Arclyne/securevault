package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;


public final class ActionRequest {

    private final Action action;
    private final JsonObject content;

    public ActionRequest(Action action, JsonObject content) {
        this.action = action;
        this.content = content;
    }

    public Action getAction() {
        return action;
    }

    public JsonObject getContent() {
        return content.deepCopy();
    }

    public Optional<String> getText(String field) {
        JsonElement element = content.get(field);
        Optional<String> text = Optional.empty();
        if (element != null && element.isJsonPrimitive() && element.getAsJsonPrimitive().isString()) {
            text = Optional.of(element.getAsString());
        }

        return text;
    }
}
