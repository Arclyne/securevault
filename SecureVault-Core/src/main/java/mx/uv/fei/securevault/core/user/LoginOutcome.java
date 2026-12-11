package mx.uv.fei.securevault.core.user;


public enum LoginOutcome {
    SUCCESS,
    BUSY,
    UNKNOWN_USER,
    INACTIVE,
    LOCKED,
    BAD_PASSWORD,
    BAD_TOTP,
    UNREADABLE_TOTP_SECRET,
    ACCOUNT_LOCKED
}
