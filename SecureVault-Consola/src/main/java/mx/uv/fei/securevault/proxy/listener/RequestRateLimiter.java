package mx.uv.fei.securevault.proxy.listener;


import java.time.Clock;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;


public final class RequestRateLimiter {

    public static final int PRUNE_THRESHOLD = 1024;
    private static final double MILLIS_PER_SECOND = 1000.0;

    private final Clock clock;
    private final int burst;
    private final double tokensPerMilli;
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public RequestRateLimiter(Clock clock, int requestsPerSecond, int burst) {
        this.clock = clock;
        this.burst = burst;
        this.tokensPerMilli = requestsPerSecond / MILLIS_PER_SECOND;
    }

    public synchronized boolean tryAcquire(String clientIp) {
        long nowMillis = clock.millis();
        if (buckets.size() >= PRUNE_THRESHOLD) {
            pruneFullBuckets(nowMillis);
        }
        TokenBucket bucket = buckets.get(clientIp);
        if (bucket == null) {
            bucket = new TokenBucket(burst, tokensPerMilli, nowMillis);
            buckets.put(clientIp, bucket);
        }

        return bucket.tryTake(nowMillis);
    }

    public synchronized int trackedClients() {
        return buckets.size();
    }

    private void pruneFullBuckets(long nowMillis) {
        Iterator<TokenBucket> iterator = buckets.values().iterator();
        while (iterator.hasNext()) {
            if (iterator.next().isFull(nowMillis)) {
                iterator.remove();
            }
        }
    }
}
