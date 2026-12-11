package mx.uv.fei.securevault.core.order;


public enum OrderRefusal {
    SESSION_REVOKED,
    ACCOUNT_CHANGED,
    PUBLIC_KEY_UNAVAILABLE,
    INVALID_SIGNATURE,
    DUPLICATE_FOLIO,
    ORDER_NOT_FOUND,
    ORDER_NOT_PENDING,
    SELF_DECISION,
    ORDER_TAMPERED
}
