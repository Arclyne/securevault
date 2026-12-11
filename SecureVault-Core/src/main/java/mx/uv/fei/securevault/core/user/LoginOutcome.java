package mx.uv.fei.securevault.core.user;


public enum LoginOutcome {
    SUCCESS,
    BUSY,
    MALFORMED_REQUEST,
    UNKNOWN_USER,
    INACTIVE,
    LOCKED,
    BAD_PASSWORD,
    ACCOUNT_LOCKED
}
