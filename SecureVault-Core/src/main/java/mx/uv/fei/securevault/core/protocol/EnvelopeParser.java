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
    private static final String INVALID_JSON_MESSAGE = "Envelope is not valid JSON";
    private static final String NOT_OBJECT_MESSAGE = "Envelope is not a JSON object";
    private static final String MISSING_TEXT_FIELD_MESSAGE = "Missing text field: ";
    private static final String MISSING_NUMBER_FIELD_MESSAGE = "Missing numeric field: ";
    private static final String FIELD_PREFIX = "Field ";
    private static final String NOT_INTEGER_SUFFIX = " is not an integer";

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
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, INVALID_JSON_MESSAGE, e);
        }
        if (!element.isJsonObject()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, NOT_OBJECT_MESSAGE);
        }

        return element.getAsJsonObject();
    }

    private String readText(JsonObject envelope, String field) throws RequestRejectedException {
        JsonElement value = envelope.get(field);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, MISSING_TEXT_FIELD_MESSAGE + field);
        }

        return value.getAsString();
    }

    private long readTimestamp(JsonObject envelope) throws RequestRejectedException {
        JsonElement value = envelope.get(TIMESTAMP_FIELD);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, MISSING_NUMBER_FIELD_MESSAGE + TIMESTAMP_FIELD);
        }

        return toExactLong(value.getAsString());
    }

    private long toExactLong(String number) throws RequestRejectedException {
        long result;
        try {
            result = new BigDecimal(number).longValueExact();
        } catch (ArithmeticException | NumberFormatException e) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY,
                    FIELD_PREFIX + TIMESTAMP_FIELD + NOT_INTEGER_SUFFIX, e);
        }

        return result;
    }
}
