package mx.uv.fei.securevault.core.session;


import java.time.Instant;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;


public final class SessionClaims {

    private final long userId;
    private final Username username;
    private final Role role;
    private final String tokenId;
    private final Instant issuedAt;
    private final Instant expiresAt;

    public SessionClaims(long userId, Username username, Role role, String tokenId, Instant issuedAt,
                         Instant expiresAt) {
        this.userId = userId;
        this.username = username;
        this.role = role;
        this.tokenId = tokenId;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
    }

    public long getUserId() {
        return userId;
    }

    public Username getUsername() {
        return username;
    }

    public Role getRole() {
        return role;
    }

    public String getTokenId() {
        return tokenId;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
