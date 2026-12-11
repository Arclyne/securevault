package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonObject;


public final class PingHandler implements ActionHandler {

    public static final String PONG_MESSAGE = "PONG";

    @Override
    public JsonObject handle(JsonObject request, RequestContext context) {
        JsonObject payload = new JsonObject();
        payload.addProperty(ResponseFactory.MESSAGE_FIELD, PONG_MESSAGE);

        return payload;
    }
}
