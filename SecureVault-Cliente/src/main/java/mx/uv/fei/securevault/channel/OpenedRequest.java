package mx.uv.fei.securevault.channel;


import javax.crypto.SecretKey;


public final class OpenedRequest {

    private final ChannelMessage message;
    private final SecretKey messageKey;

    public OpenedRequest(ChannelMessage message, SecretKey messageKey) {
        this.message = message;
        this.messageKey = messageKey;
    }

    public ChannelMessage getMessage() {
        return message;
    }

    public SecretKey getMessageKey() {
        return messageKey;
    }
}
