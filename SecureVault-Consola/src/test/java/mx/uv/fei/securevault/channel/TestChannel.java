package mx.uv.fei.securevault.channel;


import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;


final class TestChannel {

    static final String RSA = "RSA";
    static final long EPOCH_SECONDS = 1765458000L;
    static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(EPOCH_SECONDS), ZoneOffset.UTC);
    static final String USERNAME = "operador1";
    static final String BODY = "{\"action\":\"LOGIN\",\"username\":\"" + USERNAME + "\",\"note\":\"señal\"}";
    static final String RESPONSE = "{\"status\":\"OK\",\"data\":{\"role\":\"OPERADOR\"}}";
    static final String EMPTY_JSON_OBJECT = "{}";
    static final byte[] INVALID_UTF8 = {(byte) 0xC3, (byte) 0x28};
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

    static RequestSealer sealer() {
        return new RequestSealer(PROXY_KEYS.getPublic(), cipher(), FIXED_CLOCK);
    }

    static RequestOpener opener() {
        return new RequestOpener(PROXY_KEYS.getPrivate(), cipher());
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
