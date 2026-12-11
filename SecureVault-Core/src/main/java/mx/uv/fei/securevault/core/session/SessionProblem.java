package mx.uv.fei.securevault.core.session;


public enum SessionProblem {
    MISSING,
    MALFORMED,
    BAD_SIGNATURE,
    EXPIRED,
    REVOKED,
    ACCOUNT_CHANGED
}
