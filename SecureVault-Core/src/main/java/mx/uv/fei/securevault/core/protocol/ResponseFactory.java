package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonObject;


public final class ResponseFactory {

    public static final String STATUS_FIELD = "status";
    public static final String MESSAGE_FIELD = "message";
    public static final String CODE_FIELD = "code";
    public static final String TRACE_ID_FIELD = "traceId";
    public static final String DATA_FIELD = "data";

    public String success(JsonObject payload) {
        JsonObject response = new JsonObject();
        response.addProperty(STATUS_FIELD, ResponseStatus.OK.getProtocolValue());
        response.add(DATA_FIELD, payload);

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
