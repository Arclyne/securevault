package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;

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
        boolean isPing = parseAction(requestLine).map(Action.PING::equals).orElse(false);
        JsonObject response = buildResponse(ResponseStatus.ERROR, INVALID_REQUEST_MESSAGE);
        if (isPing) {
            response = buildResponse(ResponseStatus.OK, PONG_MESSAGE);
        }

        return response.toString();
    }

    public String buildErrorResponse() {
        return buildResponse(ResponseStatus.ERROR, INVALID_REQUEST_MESSAGE).toString();
    }

    private Optional<Action> parseAction(String requestLine) {
        Optional<Action> action;
        try {
            action = readAction(JsonParser.parseString(requestLine));
        } catch (JsonParseException e) {
            action = Optional.empty();
        }

        return action;
    }

    private Optional<Action> readAction(JsonElement request) {
        Optional<Action> action = Optional.empty();
        if (request.isJsonObject() && hasTextField(request.getAsJsonObject())) {
            action = Action.fromProtocolValue(request.getAsJsonObject().get(ACTION_FIELD).getAsString());
        }

        return action;
    }

    private boolean hasTextField(JsonObject request) {
        JsonElement field = request.get(ACTION_FIELD);

        return field != null && field.isJsonPrimitive() && field.getAsJsonPrimitive().isString();
    }

    private JsonObject buildResponse(ResponseStatus status, String message) {
        JsonObject response = new JsonObject();
        response.addProperty(STATUS_FIELD, status.getProtocolValue());
        response.addProperty(MESSAGE_FIELD, message);

        return response;
    }
}
