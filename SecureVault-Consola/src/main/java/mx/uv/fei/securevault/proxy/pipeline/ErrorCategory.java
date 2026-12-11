package mx.uv.fei.securevault.proxy.pipeline;


public enum ErrorCategory {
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
