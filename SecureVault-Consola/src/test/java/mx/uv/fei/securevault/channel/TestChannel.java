package mx.uv.fei.securevault.channel;


import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Base64;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;


final class TestChannel {

    static final String RSA = "RSA";
    private static final KeyPair PROXY_KEYS = generate();
    private static final KeyPair OTHER_KEYS = generate();

    private TestChannel() {
    }

    static KeyPair proxyKeys() {
        return PROXY_KEYS;
    }

    static KeyPair otherKeys() {
        return OTHER_KEYS;
    }

    static AesGcmCipher cipher() {
        return new AesGcmCipher(new SecureRandom());
    }

    static String flipBit(String line, String field) {
        JsonObject json = JsonParser.parseString(line).getAsJsonObject();
        byte[] bytes = Base64.getDecoder().decode(json.get(field).getAsString());
        bytes[0] ^= 1;
        json.addProperty(field, Base64.getEncoder().encodeToString(bytes));

        return json.toString();
    }

    static String withField(String line, String field, String value) {
        JsonObject json = JsonParser.parseString(line).getAsJsonObject();
        json.addProperty(field, value);

        return json.toString();
    }

    static String withoutField(String line, String field) {
        JsonObject json = JsonParser.parseString(line).getAsJsonObject();
        json.remove(field);

        return json.toString();
    }

    private static KeyPair generate() {
        KeyPair keys;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA);
            generator.initialize(ChannelAlgorithms.RSA_KEY_BITS);
            keys = generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }

        return keys;
    }
}
