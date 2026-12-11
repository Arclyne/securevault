package mx.uv.fei.securevault.channel;


import java.util.Base64;

import com.google.gson.JsonObject;


public final class FrameCodec {

    public static final String KEY_FIELD = "key";
    public static final String IV_FIELD = "iv";
    public static final String DATA_FIELD = "data";

    public String encodeRequest(RequestFrame frame) {
        JsonObject json = sealedToJson(frame.getSealedData());
        json.addProperty(KEY_FIELD, Base64.getEncoder().encodeToString(frame.getWrappedKey()));

        return json.toString();
    }

    public RequestFrame decodeRequest(String line) throws ChannelException {
        JsonObject json = JsonFields.parseObject(line);
        byte[] wrappedKey = JsonFields.readBase64(json, KEY_FIELD, ChannelAlgorithms.WRAPPED_KEY_BYTES);

        return new RequestFrame(wrappedKey, sealedFromJson(json));
    }

    public String encodeResponse(SealedData sealed) {
        return sealedToJson(sealed).toString();
    }

    public SealedData decodeResponse(String line) throws ChannelException {
        return sealedFromJson(JsonFields.parseObject(line));
    }

    private JsonObject sealedToJson(SealedData sealed) {
        JsonObject json = new JsonObject();
        json.addProperty(IV_FIELD, Base64.getEncoder().encodeToString(sealed.getIv()));
        json.addProperty(DATA_FIELD, Base64.getEncoder().encodeToString(sealed.getCiphertext()));

        return json;
    }

    private SealedData sealedFromJson(JsonObject json) throws ChannelException {
        byte[] iv = JsonFields.readBase64(json, IV_FIELD, ChannelAlgorithms.IV_BYTES);

        return new SealedData(iv, JsonFields.readBase64(json, DATA_FIELD));
    }
}
