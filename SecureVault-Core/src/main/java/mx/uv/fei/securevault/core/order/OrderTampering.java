package mx.uv.fei.securevault.core.order;


public enum OrderTampering {
    UNREADABLE_FIELD,
    INVALID_VALUE,
    DOCUMENT_SEQUENCE,
    DOCUMENT_HASH_MISMATCH,
    REQUESTER_KEY_UNAVAILABLE,
    INVALID_SIGNATURE
}
