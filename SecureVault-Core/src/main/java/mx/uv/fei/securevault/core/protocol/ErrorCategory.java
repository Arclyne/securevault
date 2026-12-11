package mx.uv.fei.securevault.core.protocol;


public enum ErrorCategory {
    AUTHENTICATION(100),
    PERMISSION(200),
    INVALID_INPUT(300),
    INTEGRITY(400),
    INTERNAL(500);

    private final int code;

    ErrorCategory(int code) {
        this.code = code;
    }

    public int getCode() {
        return code;
    }
}
