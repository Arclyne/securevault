package mx.uv.fei.securevault.core.protocol;


import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;


public final class RequestHandler {

    public static final String ACTION_FIELD = "action";
    public static final String STATUS_FIELD = "status";
    public static final String MESSAGE_FIELD = "message";
    public static final String PONG_MESSAGE = "PONG";
    public static final String INVALID_REQUEST_MESSAGE = "Solicitud inválida";

    public String handle(String requestLine) {
        Action action = parseAction(requestLine);
        JsonObject response;
        if (action == Action.PING) {
            response = buildResponse(ResponseStatus.OK, PONG_MESSAGE);
        } else {
            response = buildResponse(ResponseStatus.ERROR, INVALID_REQUEST_MESSAGE);
        }

        return response.toString();
    }

    public String buildErrorResponse() {
        return buildResponse(ResponseStatus.ERROR, INVALID_REQUEST_MESSAGE).toString();
    }

    private Action parseAction(String requestLine) {
        Action action = null;
        try {
            JsonElement request = JsonParser.parseString(requestLine);
            action = readAction(request);
        } catch (JsonParseException e) {
            action = null;
        }

        return action;
    }

    private Action readAction(JsonElement request) {
        Action action = null;
        if (request.isJsonObject() && hasTextField(request.getAsJsonObject())) {
            action = findAction(request.getAsJsonObject().get(ACTION_FIELD).getAsString());
        }

        return action;
    }

    private boolean hasTextField(JsonObject request) {
        JsonElement field = request.get(ACTION_FIELD);

        return field != null && field.isJsonPrimitive() && field.getAsJsonPrimitive().isString();
    }

    private Action findAction(String actionName) {
        Action found = null;
        for (Action candidate : Action.values()) {
            if (candidate.name().equals(actionName)) {
                found = candidate;
            }
        }

        return found;
    }

    private JsonObject buildResponse(ResponseStatus status, String message) {
        JsonObject response = new JsonObject();
        response.addProperty(STATUS_FIELD, status.name());
        response.addProperty(MESSAGE_FIELD, message);

        return response;
    }
}
