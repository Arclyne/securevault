package mx.uv.fei.securevault.core.protocol;


import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;


public final class ResponseFactory {

    public static final String STATUS_FIELD = "status";
    public static final String MESSAGE_FIELD = "message";
    public static final String CODE_FIELD = "code";
    public static final String TRACE_ID_FIELD = "traceId";

    public String success(JsonObject payload) {
        JsonObject response = new JsonObject();
        response.addProperty(STATUS_FIELD, ResponseStatus.OK.getProtocolValue());
        for (Map.Entry<String, JsonElement> field : payload.entrySet()) {
            response.add(field.getKey(), field.getValue());
        }

        return response.toString();
    }

    public String error(ErrorCategory category, String traceId) {
        JsonObject response = new JsonObject();
        response.addProperty(STATUS_FIELD, ResponseStatus.ERROR.getProtocolValue());
        response.addProperty(CODE_FIELD, category.getCode());
        response.addProperty(TRACE_ID_FIELD, traceId);

        return response.toString();
    }
}
