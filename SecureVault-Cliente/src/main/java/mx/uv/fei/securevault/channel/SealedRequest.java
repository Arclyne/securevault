package mx.uv.fei.securevault.channel;


import javax.crypto.SecretKey;


public final class SealedRequest {

    private final String line;
    private final SecretKey messageKey;

    public SealedRequest(String line, SecretKey messageKey) {
        this.line = line;
        this.messageKey = messageKey;
    }

    public String getLine() {
        return line;
    }

    public SecretKey getMessageKey() {
        return messageKey;
    }
}
