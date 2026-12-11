package mx.uv.fei.securevault.channel;


import java.util.Arrays;
import java.util.Base64;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;


final class JsonFields {

    private static final String NOT_OBJECT_MESSAGE = "Message is not a JSON object";
    private static final String MISSING_TEXT_MESSAGE = "Missing text field: ";
    private static final String MISSING_NUMBER_MESSAGE = "Missing integer field: ";
    private static final String NOT_BASE64_MESSAGE = "Field is not canonical Base64: ";
    private static final String WRONG_LENGTH_MESSAGE = "Field has the wrong length: ";

    private JsonFields() {
    }

    static JsonObject parseObject(String text) throws ChannelException {
        JsonElement element;
        try {
            element = JsonParser.parseString(text);
        } catch (JsonParseException e) {
            throw new ChannelException(NOT_OBJECT_MESSAGE, e);
        }
        if (!element.isJsonObject()) {
            throw new ChannelException(NOT_OBJECT_MESSAGE);
        }

        return element.getAsJsonObject();
    }

    static String readText(JsonObject object, String field) throws ChannelException {
        JsonElement value = object.get(field);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
            throw new ChannelException(MISSING_TEXT_MESSAGE + field);
        }

        return value.getAsString();
    }

    static long readLong(JsonObject object, String field) throws ChannelException {
        JsonElement value = object.get(field);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) {
            throw new ChannelException(MISSING_NUMBER_MESSAGE + field);
        }
        long number;
        try {
            number = value.getAsBigDecimal().longValueExact();
        } catch (ArithmeticException | NumberFormatException e) {
            throw new ChannelException(MISSING_NUMBER_MESSAGE + field, e);
        }

        return number;
    }

    static byte[] readBase64(JsonObject object, String field) throws ChannelException {
        String encoded = readText(object, field);
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new ChannelException(NOT_BASE64_MESSAGE + field, e);
        }
        if (bytes.length == 0 || !Base64.getEncoder().encodeToString(bytes).equals(encoded)) {
            throw new ChannelException(NOT_BASE64_MESSAGE + field);
        }

        return bytes;
    }

    static byte[] readBase64(JsonObject object, String field, int expectedLength) throws ChannelException {
        byte[] bytes = readBase64(object, field);
        if (bytes.length != expectedLength) {
            Arrays.fill(bytes, (byte) 0);
            throw new ChannelException(WRONG_LENGTH_MESSAGE + field);
        }

        return bytes;
    }
}
