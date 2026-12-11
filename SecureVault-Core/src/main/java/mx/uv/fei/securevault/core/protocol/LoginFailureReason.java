package mx.uv.fei.securevault.core.protocol;


import java.util.EnumMap;
import java.util.Map;

import mx.uv.fei.securevault.core.user.LoginOutcome;


public enum LoginFailureReason {
    MALFORMED_REQUEST,
    UNKNOWN_USER,
    INACTIVE,
    LOCKED,
    BAD_PASSWORD,
    BAD_TOTP,
    UNREADABLE_TOTP_SECRET,
    ACCOUNT_LOCKED;

    private static final String NOT_A_FAILURE_MESSAGE = "Login outcome is not a failure: ";
    private static final Map<LoginOutcome, LoginFailureReason> BY_OUTCOME = new EnumMap<>(LoginOutcome.class);

    static {
        BY_OUTCOME.put(LoginOutcome.UNKNOWN_USER, UNKNOWN_USER);
        BY_OUTCOME.put(LoginOutcome.INACTIVE, INACTIVE);
        BY_OUTCOME.put(LoginOutcome.LOCKED, LOCKED);
        BY_OUTCOME.put(LoginOutcome.BAD_PASSWORD, BAD_PASSWORD);
        BY_OUTCOME.put(LoginOutcome.BAD_TOTP, BAD_TOTP);
        BY_OUTCOME.put(LoginOutcome.UNREADABLE_TOTP_SECRET, UNREADABLE_TOTP_SECRET);
        BY_OUTCOME.put(LoginOutcome.ACCOUNT_LOCKED, ACCOUNT_LOCKED);
    }

    public static LoginFailureReason of(LoginOutcome outcome) {
        LoginFailureReason reason = BY_OUTCOME.get(outcome);
        if (reason == null) {
            throw new IllegalArgumentException(NOT_A_FAILURE_MESSAGE + outcome);
        }

        return reason;
    }
}
