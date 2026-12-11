package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.StoredPassword;
import org.junit.jupiter.api.Test;


public class UserCredentialsTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final Duration ONE_MINUTE = Duration.ofMinutes(1);
    private static final int ITERATIONS = 600000;

    @Test
    public void isLockedAt_NoLock_ReturnsFalse() {
        assertFalse(accountLockedUntil(Optional.empty()).isLockedAt(NOW));
    }

    @Test
    public void isLockedAt_LockInTheFuture_ReturnsTrue() {
        assertTrue(accountLockedUntil(Optional.of(NOW.plus(ONE_MINUTE))).isLockedAt(NOW));
    }

    @Test
    public void isLockedAt_LockInThePast_ReturnsFalse() {
        assertFalse(accountLockedUntil(Optional.of(NOW.minus(ONE_MINUTE))).isLockedAt(NOW));
    }

    @Test
    public void isLockedAt_LockEndingNow_ReturnsFalse() {
        assertFalse(accountLockedUntil(Optional.of(NOW)).isLockedAt(NOW));
    }

    private static UserCredentials accountLockedUntil(Optional<Instant> lockedUntil) {
        StoredPassword password = new StoredPassword(new byte[StoredPassword.HASH_LENGTH],
                new byte[StoredPassword.SALT_LENGTH], ITERATIONS);

        return new UserCredentials(InMemoryCredentialStore.AUTHORIZER_ID,
                Username.of(InMemoryCredentialStore.AUTHORIZER), Role.AUTHORIZER, password, 0, lockedUntil, true,
                Optional.empty());
    }
}
