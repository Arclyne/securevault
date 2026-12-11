package mx.uv.fei.securevault.core.network;


import java.io.IOException;


public class InvalidFrameException extends IOException {

    public InvalidFrameException(String message) {
        super(message);
    }

    public InvalidFrameException(String message, Throwable cause) {
        super(message, cause);
    }
}
