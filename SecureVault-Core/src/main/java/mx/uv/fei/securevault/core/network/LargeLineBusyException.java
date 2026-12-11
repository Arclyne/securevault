package mx.uv.fei.securevault.core.network;


public final class LargeLineBusyException extends InvalidFrameException {

    public LargeLineBusyException(String message) {
        super(message);
    }

    public LargeLineBusyException(String message, Throwable cause) {
        super(message, cause);
    }
}
