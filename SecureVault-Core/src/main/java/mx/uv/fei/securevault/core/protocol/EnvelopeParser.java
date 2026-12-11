package mx.uv.fei.securevault.core.protocol;


import java.math.BigDecimal;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;


public final class EnvelopeParser {

    public static final String KEY_ID_FIELD = "keyId";
    public static final String TIMESTAMP_FIELD = "timestamp";
    public static final String NONCE_FIELD = "nonce";
    public static final String BODY_FIELD = "body";
    public static final String SIGNATURE_FIELD = "hmac";

    public ProxyEnvelope parse(String line) throws RequestRejectedException {
        JsonObject envelope = readObject(line);

        return new ProxyEnvelope(readText(envelope, KEY_ID_FIELD), readTimestamp(envelope),
                readText(envelope, NONCE_FIELD), readText(envelope, BODY_FIELD), readText(envelope, SIGNATURE_FIELD));
    }

    private JsonObject readObject(String line) throws RequestRejectedException {
        JsonElement element;
        try {
            element = JsonParser.parseString(line);
        } catch (JsonParseException e) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "El sobre no es JSON válido", e);
        }
        if (!element.isJsonObject()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "El sobre no es un objeto JSON");
        }

        return element.getAsJsonObject();
    }

    private String readText(JsonObject envelope, String field) throws RequestRejectedException {
        JsonElement value = envelope.get(field);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Falta el campo de texto " + field);
        }

        return value.getAsString();
    }

    private long readTimestamp(JsonObject envelope) throws RequestRejectedException {
        JsonElement value = envelope.get(TIMESTAMP_FIELD);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Falta el campo numérico " + TIMESTAMP_FIELD);
        }

        return toExactLong(value.getAsString());
    }

    private long toExactLong(String number) throws RequestRejectedException {
        long result;
        try {
            result = new BigDecimal(number).longValueExact();
        } catch (ArithmeticException | NumberFormatException e) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "El campo " + TIMESTAMP_FIELD + " no es entero", e);
        }

        return result;
    }
}
