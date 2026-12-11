package mx.uv.fei.securevault.channel;


public final class ChannelMessage {

    private final long timestamp;
    private final String nonce;
    private final String body;

    public ChannelMessage(long timestamp, String nonce, String body) {
        this.timestamp = timestamp;
        this.nonce = nonce;
        this.body = body;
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
}
