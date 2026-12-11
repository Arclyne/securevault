package mx.uv.fei.securevault.core.user;


import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.StoredPassword;


public final class UserCredentials {

    private final long id;
    private final Username username;
    private final Role role;
    private final StoredPassword storedPassword;
    private final int failedAttempts;
    private final Optional<Instant> lockedUntil;
    private final boolean active;
    private final Optional<byte[]> encryptedTotpSecret;

    public UserCredentials(long id, Username username, Role role, StoredPassword storedPassword, int failedAttempts,
                           Optional<Instant> lockedUntil, boolean active, Optional<byte[]> encryptedTotpSecret) {
        this.id = id;
        this.username = username;
        this.role = role;
        this.storedPassword = storedPassword;
        this.failedAttempts = failedAttempts;
        this.lockedUntil = lockedUntil;
        this.active = active;
        this.encryptedTotpSecret = encryptedTotpSecret.map(byte[]::clone);
    }

    public long getId() {
        return id;
    }

    public Username getUsername() {
        return username;
    }

    public Role getRole() {
        return role;
    }

    public StoredPassword getStoredPassword() {
        return storedPassword;
    }

    public int getFailedAttempts() {
        return failedAttempts;
    }

    public Optional<Instant> getLockedUntil() {
        return lockedUntil;
    }

    public boolean isLockedAt(Instant now) {
        return lockedUntil.map(until -> until.isAfter(now)).orElse(false);
    }

    public boolean isActive() {
        return active;
    }

    public Optional<byte[]> getEncryptedTotpSecret() {
        return encryptedTotpSecret.map(byte[]::clone);
    }
}
