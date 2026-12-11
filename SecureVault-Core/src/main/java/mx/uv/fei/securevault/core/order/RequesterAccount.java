package mx.uv.fei.securevault.core.order;


import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class RequesterAccount {

    private final String username;
    private final Role role;
    private final boolean active;
    private final boolean revoked;
    private final Optional<byte[]> publicKey;

    RequesterAccount(String username, Role role, boolean active, boolean revoked, Optional<byte[]> publicKey) {
        this.username = username;
        this.role = role;
        this.active = active;
        this.revoked = revoked;
        this.publicKey = publicKey;
    }

    boolean isRevoked() {
        return revoked;
    }

    boolean matches(SessionClaims session) {
        return active && username.equals(session.getUsername().getValue()) && role == session.getRole();
    }

    Optional<byte[]> getPublicKey() {
        return publicKey;
    }
}
