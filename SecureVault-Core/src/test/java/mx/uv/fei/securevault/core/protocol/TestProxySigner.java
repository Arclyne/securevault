package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.AccessKeyId;
import mx.uv.fei.securevault.core.domain.InvalidDomainValueException;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;


public final class TestProxySigner {

    public static final String KEY_ID = "proxy-01";
    public static final String ENCODED_KEY = "c2VjdXJldmF1bHQtcHJveHktdGVzdC1rZXktMzItYnl0ZXMh";
    public static final String PING_BODY = "{\"action\":\"PING\"}";

    private TestProxySigner() {
    }

    public static SecretKey key() {
        return new SecretKeySpec(Base64.getDecoder().decode(ENCODED_KEY), MessageAuthenticator.ALGORITHM);
    }

    public static AccessKeyId keyId() throws InvalidDomainValueException {
        return AccessKeyId.of(KEY_ID);
    }

    public static ProxyEnvelope envelopeFor(String body) throws GeneralSecurityException {
        return envelopeFor(body, Instant.now().getEpochSecond(), UUID.randomUUID().toString());
    }

    public static ProxyEnvelope envelopeFor(String body, long timestamp, String nonce)
            throws GeneralSecurityException {
        ProxyEnvelope unsigned = new ProxyEnvelope(KEY_ID, timestamp, nonce, body, "");
        String signature = Base64.getEncoder().encodeToString(
                new MessageAuthenticator(key()).sign(unsigned.getSignedContent()));

        return new ProxyEnvelope(KEY_ID, timestamp, nonce, body, signature);
    }

    public static String lineFor(String body) throws GeneralSecurityException {
        return toLine(envelopeFor(body));
    }

    public static String lineFor(String body, long timestamp, String nonce) throws GeneralSecurityException {
        return toLine(envelopeFor(body, timestamp, nonce));
    }

    public static String toLine(ProxyEnvelope envelope) {
        JsonObject json = new JsonObject();
        json.addProperty(EnvelopeParser.KEY_ID_FIELD, envelope.getKeyId());
        json.addProperty(EnvelopeParser.TIMESTAMP_FIELD, envelope.getTimestamp());
        json.addProperty(EnvelopeParser.NONCE_FIELD, envelope.getNonce());
        json.addProperty(EnvelopeParser.BODY_FIELD, envelope.getBody());
        json.addProperty(EnvelopeParser.SIGNATURE_FIELD, envelope.getSignature());

        return json.toString();
    }
}
