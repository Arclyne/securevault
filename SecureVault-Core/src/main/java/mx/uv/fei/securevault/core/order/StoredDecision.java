package mx.uv.fei.securevault.core.order;


import java.time.Instant;
import java.util.Optional;


final class StoredDecision {

    private final StoredAuthorizer authorizer;
    private final Optional<byte[]> signature;
    private final Optional<Instant> decidedAt;

    StoredDecision(StoredAuthorizer authorizer, Optional<byte[]> signature, Optional<Instant> decidedAt) {
        this.authorizer = authorizer;
        this.signature = signature;
        this.decidedAt = decidedAt;
    }

    StoredAuthorizer getAuthorizer() {
        return authorizer;
    }

    Optional<byte[]> getSignature() {
        return signature;
    }

    Optional<Instant> getDecidedAt() {
        return decidedAt;
    }
}
