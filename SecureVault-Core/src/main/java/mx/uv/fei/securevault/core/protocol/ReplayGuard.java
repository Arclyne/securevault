package mx.uv.fei.securevault.core.protocol;


import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;


public final class ReplayGuard {

    public static final int DEFAULT_MAX_REMEMBERED_NONCES = 10000;
    public static final int MIN_NONCE_LENGTH = 16;
    public static final int MAX_NONCE_LENGTH = 64;
    private static final Pattern NONCE_FORMAT = Pattern.compile(
            "^[A-Za-z0-9-]{" + MIN_NONCE_LENGTH + "," + MAX_NONCE_LENGTH + "}$");
    private static final String STALE_TIMESTAMP_MESSAGE = "Timestamp outside the allowed window";
    private static final String INVALID_NONCE_MESSAGE = "Nonce has an invalid format";
    private static final String NONCE_CAP_MESSAGE = "Remembered nonce cap reached";
    private static final String REPEATED_NONCE_MESSAGE = "Repeated nonce (possible replay)";
    private static final String CLOCK_MOVED_BACKWARD_MESSAGE = "Server clock moved backward beyond the allowed skew";

    private final Clock clock;
    private final long maxClockSkewSeconds;
    private final int maxRememberedNonces;
    private final Map<String, Long> nonceExpirations = new HashMap<>();
    private long latestSecond = Long.MIN_VALUE;
    private long lastPurgeSecond = Long.MIN_VALUE;

    public ReplayGuard(Clock clock, long maxClockSkewSeconds, int maxRememberedNonces) {
        this.clock = clock;
        this.maxClockSkewSeconds = maxClockSkewSeconds;
        this.maxRememberedNonces = maxRememberedNonces;
    }

    public void check(ProxyEnvelope envelope) throws RequestRejectedException {
        requireValidNonce(envelope.getNonce());
        rememberWithinWindow(envelope);
    }

    private void requireValidNonce(String nonce) throws RequestRejectedException {
        if (!NONCE_FORMAT.matcher(nonce).matches()) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, INVALID_NONCE_MESSAGE);
        }
    }

    private synchronized void rememberWithinWindow(ProxyEnvelope envelope) throws RequestRejectedException {
        long now = clock.instant().getEpochSecond();
        latestSecond = Math.max(latestSecond, now);
        requireStableClock(now);
        requireFreshTimestamp(envelope.getTimestamp(), now);
        purgeOncePerSecond();
        rememberNonce(envelope.getNonce(), envelope.getTimestamp() + maxClockSkewSeconds);
    }

    private void requireStableClock(long now) throws RequestRejectedException {
        if (now < latestSecond - maxClockSkewSeconds) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, CLOCK_MOVED_BACKWARD_MESSAGE);
        }
    }

    private void requireFreshTimestamp(long timestamp, long now) throws RequestRejectedException {
        if (timestamp < latestSecond - maxClockSkewSeconds || timestamp > now + maxClockSkewSeconds) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, STALE_TIMESTAMP_MESSAGE);
        }
    }

    private void purgeOncePerSecond() {
        if (latestSecond > lastPurgeSecond) {
            nonceExpirations.values().removeIf(expiration -> expiration < latestSecond);
            lastPurgeSecond = latestSecond;
        }
    }

    private void rememberNonce(String nonce, long expiration) throws RequestRejectedException {
        if (nonceExpirations.containsKey(nonce)) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, REPEATED_NONCE_MESSAGE);
        }
        if (nonceExpirations.size() >= maxRememberedNonces) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, NONCE_CAP_MESSAGE);
        }
        nonceExpirations.put(nonce, expiration);
    }
}
