package mx.uv.fei.securevault.core.audit;


public enum AuditChainStatus {

    INTACT,
    ENTRY_ALTERED,
    ENTRIES_MISSING_BEFORE,
    ENTRIES_MISSING_AT_END,
    ANCHOR_BEHIND,
    ANCHOR_STALE,
    ANCHOR_MISSING
}
