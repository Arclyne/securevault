package mx.uv.fei.securevault.proxy.intake;


public enum FreshnessVerdict {
    FRESH,
    CLOCK_SKEW,
    SENT_BEFORE_RESTART,
    MALFORMED_NONCE,
    REPLAYED,
    CACHE_FULL
}
