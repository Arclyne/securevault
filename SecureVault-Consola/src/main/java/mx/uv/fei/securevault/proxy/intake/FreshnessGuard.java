package mx.uv.fei.securevault.proxy.intake;


import java.time.Clock;
import java.util.HashSet;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.regex.Pattern;

import mx.uv.fei.securevault.channel.ChannelMessage;


public final class FreshnessGuard {

    private static final Pattern UUID_FORMAT =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final long MILLIS_PER_SECOND = 1000L;

    private final Clock clock;
    private final long maxSkewSeconds;
    private final int capacity;
    private final Set<String> seenNonces = new HashSet<>();
    private final PriorityQueue<NonceExpiry> expirations = new PriorityQueue<>();
    private final long startupSeconds;
    private long highWaterSeconds;

    public FreshnessGuard(Clock clock, int maxSkewSeconds, int capacity) {
        this.clock = clock;
        this.maxSkewSeconds = maxSkewSeconds;
        this.capacity = capacity;
        this.startupSeconds = clock.millis() / MILLIS_PER_SECOND;
        this.highWaterSeconds = startupSeconds;
    }

    public synchronized FreshnessVerdict check(ChannelMessage message) {
        highWaterSeconds = Math.max(highWaterSeconds, clock.millis() / MILLIS_PER_SECOND);
        long nowSeconds = highWaterSeconds;
        forgetExpired(nowSeconds);
        FreshnessVerdict verdict = evaluate(message, nowSeconds);
        if (verdict == FreshnessVerdict.FRESH) {
            remember(message);
        }

        return verdict;
    }

    private FreshnessVerdict evaluate(ChannelMessage message, long nowSeconds) {
        FreshnessVerdict verdict = FreshnessVerdict.FRESH;
        if (!UUID_FORMAT.matcher(message.getNonce()).matches()) {
            verdict = FreshnessVerdict.MALFORMED_NONCE;
        } else if (isOutsideWindow(message.getTimestamp(), nowSeconds)) {
            verdict = FreshnessVerdict.CLOCK_SKEW;
        } else if (message.getTimestamp() <= startupSeconds + maxSkewSeconds) {
            verdict = FreshnessVerdict.SENT_BEFORE_RESTART;
        } else if (seenNonces.contains(message.getNonce())) {
            verdict = FreshnessVerdict.REPLAYED;
        } else if (seenNonces.size() >= capacity) {
            verdict = FreshnessVerdict.CACHE_FULL;
        }

        return verdict;
    }

    private boolean isOutsideWindow(long timestamp, long nowSeconds) {
        return timestamp < nowSeconds - maxSkewSeconds || timestamp > nowSeconds + maxSkewSeconds;
    }

    private void remember(ChannelMessage message) {
        seenNonces.add(message.getNonce());
        expirations.add(new NonceExpiry(message.getTimestamp() + maxSkewSeconds, message.getNonce()));
    }

    private void forgetExpired(long nowSeconds) {
        while (!expirations.isEmpty() && expirations.peek().getExpiresAtSeconds() < nowSeconds) {
            seenNonces.remove(expirations.poll().getNonce());
        }
    }
}
