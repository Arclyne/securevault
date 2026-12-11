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

    public UserCredentials(long id, Username username, Role role, StoredPassword storedPassword, int failedAttempts,
                           Optional<Instant> lockedUntil, boolean active) {
        this.id = id;
        this.username = username;
        this.role = role;
        this.storedPassword = storedPassword;
        this.failedAttempts = failedAttempts;
        this.lockedUntil = lockedUntil;
        this.active = active;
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

    public boolean isActive() {
        return active;
    }
}
