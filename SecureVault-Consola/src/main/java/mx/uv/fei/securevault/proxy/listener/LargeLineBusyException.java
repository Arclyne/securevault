package mx.uv.fei.securevault.proxy.listener;


public final class LargeLineBusyException extends InvalidLineException {

    public LargeLineBusyException(String message) {
        super(message);
    }

    public LargeLineBusyException(String message, Throwable cause) {
        super(message, cause);
    }
}
