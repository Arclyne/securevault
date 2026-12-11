package mx.uv.fei.securevault.core.order;


import java.time.Instant;
import java.util.Optional;


final class StoredDecision {

    private final Optional<byte[]> authorizerKey;
    private final byte[] signature;
    private final Instant decidedAt;

    StoredDecision(Optional<byte[]> authorizerKey, byte[] signature, Instant decidedAt) {
        this.authorizerKey = authorizerKey;
        this.signature = signature;
        this.decidedAt = decidedAt;
    }

    Optional<byte[]> getAuthorizerKey() {
        return authorizerKey;
    }

    byte[] getSignature() {
        return signature;
    }

    Instant getDecidedAt() {
        return decidedAt;
    }
}
