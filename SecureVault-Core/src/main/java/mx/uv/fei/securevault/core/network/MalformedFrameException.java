package mx.uv.fei.securevault.core.network;


public class MalformedFrameException extends InvalidFrameException {

    public MalformedFrameException(String message) {
        super(message);
    }

    public MalformedFrameException(String message, Throwable cause) {
        super(message, cause);
    }
}
