package mx.uv.fei.securevault.proxy.listener;


import java.io.IOException;


public class InvalidLineException extends IOException {

    public InvalidLineException(String message) {
        super(message);
    }

    public InvalidLineException(String message, Throwable cause) {
        super(message, cause);
    }
}
