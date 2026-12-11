package mx.uv.fei.securevault.proxy.intake;


public enum FreshnessVerdict {
    FRESH,
    CLOCK_SKEW,
    MALFORMED_NONCE,
    REPLAYED,
    CACHE_FULL
}
