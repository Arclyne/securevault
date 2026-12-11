package mx.uv.fei.securevault.core.user;


public enum ConfirmationOutcome {
    CONFIRMED,
    UNKNOWN_USER,
    INACTIVE,
    LOCKED,
    BAD_TOTP,
    CODE_ALREADY_USED,
    UNREADABLE_TOTP_SECRET,
    ACCOUNT_LOCKED
}
