package mx.uv.fei.securevault.client.network;


public final class ServerCallException extends Exception {

    public static final int NO_CODE = 0;

    private final int code;

    public ServerCallException(int code, String message) {
        super(message);
        this.code = code;
    }

    public ServerCallException(String message, Throwable cause) {
        super(message, cause);
        this.code = NO_CODE;
    }

    public int getCode() {
        return code;
    }
}
