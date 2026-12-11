package mx.uv.fei.securevault.core.protocol;


public final class ProxyEnvelope {

    private static final String SEPARATOR = "\n";

    private final String keyId;
    private final long timestamp;
    private final String nonce;
    private final String body;
    private final String signature;

    public ProxyEnvelope(String keyId, long timestamp, String nonce, String body, String signature) {
        this.keyId = keyId;
        this.timestamp = timestamp;
        this.nonce = nonce;
        this.body = body;
        this.signature = signature;
    }

    public String getKeyId() {
        return keyId;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getNonce() {
        return nonce;
    }

    public String getBody() {
        return body;
    }

    public String getSignature() {
        return signature;
    }

    public String getSignedContent() {
        return String.join(SEPARATOR, keyId, String.valueOf(timestamp), nonce, body);
    }
}
