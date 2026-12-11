package mx.uv.fei.securevault.proxy.listener;


final class TokenBucket {

    private final double capacity;
    private final double tokensPerMilli;
    private double tokens;
    private long lastRefillMillis;

    TokenBucket(double capacity, double tokensPerMilli, long nowMillis) {
        this.capacity = capacity;
        this.tokensPerMilli = tokensPerMilli;
        this.tokens = capacity;
        this.lastRefillMillis = nowMillis;
    }

    boolean tryTake(long nowMillis) {
        refill(nowMillis);
        boolean taken = tokens >= 1;
        if (taken) {
            tokens -= 1;
        }

        return taken;
    }

    boolean isFull(long nowMillis) {
        refill(nowMillis);

        return tokens >= capacity;
    }

    private void refill(long nowMillis) {
        long elapsedMillis = Math.max(0L, nowMillis - lastRefillMillis);
        tokens = Math.min(capacity, tokens + elapsedMillis * tokensPerMilli);
        lastRefillMillis = Math.max(lastRefillMillis, nowMillis);
    }
}
