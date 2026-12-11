package mx.uv.fei.securevault.core.network;


import java.io.IOException;


public class FrameTooLargeException extends IOException {

    public FrameTooLargeException(String message) {
        super(message);
    }
}
