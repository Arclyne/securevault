package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonObject;


public final class ActionRequest {

    private final Action action;
    private final JsonObject content;

    public ActionRequest(Action action, JsonObject content) {
        this.action = action;
        this.content = content.deepCopy();
    }

    public Action getAction() {
        return action;
    }

    public JsonObject getContent() {
        return content.deepCopy();
    }
}
