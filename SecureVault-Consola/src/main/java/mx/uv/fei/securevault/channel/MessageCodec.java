package mx.uv.fei.securevault.channel;


import java.nio.charset.StandardCharsets;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;


public final class MessageCodec {

    public static final String TIMESTAMP_FIELD = "timestamp";
    public static final String NONCE_FIELD = "nonce";
    public static final String BODY_FIELD = "body";
    private static final String INVALID_UTF8_MESSAGE = "Message is not valid UTF-8";

    private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

    public byte[] encode(ChannelMessage message) {
        JsonObject json = new JsonObject();
        json.addProperty(TIMESTAMP_FIELD, message.getTimestamp());
        json.addProperty(NONCE_FIELD, message.getNonce());
        json.addProperty(BODY_FIELD, message.getBody());

        return gson.toJson(json).getBytes(StandardCharsets.UTF_8);
    }

    public ChannelMessage decode(byte[] plaintext) throws ChannelException {
        JsonObject json = JsonFields.parseObject(Utf8.decode(plaintext, INVALID_UTF8_MESSAGE));

        return new ChannelMessage(JsonFields.readLong(json, TIMESTAMP_FIELD), JsonFields.readText(json, NONCE_FIELD),
                JsonFields.readText(json, BODY_FIELD));
    }
}
