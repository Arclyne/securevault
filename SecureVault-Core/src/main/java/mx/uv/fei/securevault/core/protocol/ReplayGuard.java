package mx.uv.fei.securevault.core.protocol;


import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;


public final class ReplayGuard {

    public static final int DEFAULT_MAX_REMEMBERED_NONCES = 10000;
    public static final int MAX_NONCE_LENGTH = 64;

    private final Clock clock;
    private final long maxClockSkewSeconds;
    private final int maxRememberedNonces;
    private final ConcurrentMap<String, Long> nonceExpirations = new ConcurrentHashMap<>();

    public ReplayGuard(Clock clock, long maxClockSkewSeconds, int maxRememberedNonces) {
        this.clock = clock;
        this.maxClockSkewSeconds = maxClockSkewSeconds;
        this.maxRememberedNonces = maxRememberedNonces;
    }

    public void check(ProxyEnvelope envelope) throws RequestRejectedException {
        long now = clock.instant().getEpochSecond();
        requireFreshTimestamp(envelope.getTimestamp(), now);
        requireValidNonce(envelope.getNonce());
        forgetExpiredNonces(now);
        rememberNonce(envelope.getNonce(), envelope.getTimestamp() + maxClockSkewSeconds);
    }

    private void requireFreshTimestamp(long timestamp, long now) throws RequestRejectedException {
        if (timestamp < now - maxClockSkewSeconds || timestamp > now + maxClockSkewSeconds) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Timestamp fuera de la ventana permitida");
        }
    }

    private void requireValidNonce(String nonce) throws RequestRejectedException {
        if (nonce.isEmpty() || nonce.length() > MAX_NONCE_LENGTH) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Nonce vacío o demasiado largo");
        }
    }

    private void forgetExpiredNonces(long now) {
        nonceExpirations.values().removeIf(expiration -> expiration < now);
    }

    private void rememberNonce(String nonce, long expiration) throws RequestRejectedException {
        if (nonceExpirations.size() >= maxRememberedNonces) {
            throw new RequestRejectedException(ErrorCategory.INTERNAL, "Se alcanzó el tope de nonce recordados");
        }
        if (nonceExpirations.putIfAbsent(nonce, expiration) != null) {
            throw new RequestRejectedException(ErrorCategory.INTEGRITY, "Nonce repetido (posible replay)");
        }
    }
}
