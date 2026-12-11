package mx.uv.fei.securevault.proxy.listener;


public final class LineTooLongException extends InvalidLineException {

    public LineTooLongException(String message) {
        super(message);
    }
}
