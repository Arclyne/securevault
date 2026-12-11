package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.StoredPassword;


public final class InMemoryCredentialStore implements CredentialStore {

    public static final String ACTIVE_USER = "operador1";
    public static final String INACTIVE_USER = "operador9";
    public static final String PASSWORD = "Operador1#2026";
    public static final int LOCK_THRESHOLD = 5;
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int HASH_BITS = 256;
    private static final byte[] SALT = new byte[StoredPassword.SALT_LENGTH];
    private static final int MAX_LOCK_EXPONENT = 4;
    private static final long MAX_LOCK_MINUTES = 15L;

    private final Map<Username, UserCredentials> accounts = new HashMap<>();

    public InMemoryCredentialStore() throws GeneralSecurityException {
        StoredPassword storedPassword = storedPasswordOf(PASSWORD);
        add(new UserCredentials(1L, Username.of(ACTIVE_USER), Role.OPERATOR, storedPassword, 0,
                Optional.empty(), true));
        add(new UserCredentials(2L, Username.of(INACTIVE_USER), Role.OPERATOR, storedPassword, 0,
                Optional.empty(), false));
    }

    @Override
    public synchronized Optional<UserCredentials> findCredentials(Username username) {
        return Optional.ofNullable(accounts.get(username));
    }

    @Override
    public synchronized boolean recordFailedLogin(long userId, Instant now) {
        UserCredentials account = byId(userId);
        boolean updated = !isLocked(account, now);
        if (updated) {
            int attempts = account.getFailedAttempts() + 1;
            add(copyOf(account, attempts, lockFor(attempts, now).map(Optional::of).orElse(account.getLockedUntil())));
        }

        return updated;
    }

    @Override
    public synchronized boolean recordSuccessfulLogin(long userId, Instant now) {
        UserCredentials account = byId(userId);
        boolean updated = !isLocked(account, now);
        if (updated) {
            add(copyOf(account, 0, Optional.empty()));
        }

        return updated;
    }

    public synchronized void lockUntil(String username, Instant lockedUntil) {
        UserCredentials account = accounts.get(Username.of(username));
        add(copyOf(account, account.getFailedAttempts(), Optional.of(lockedUntil)));
    }

    private Optional<Instant> lockFor(int attempts, Instant now) {
        Optional<Instant> lockedUntil = Optional.empty();
        if (attempts >= LOCK_THRESHOLD) {
            long minutes = Math.min(1L << Math.min(attempts - LOCK_THRESHOLD, MAX_LOCK_EXPONENT), MAX_LOCK_MINUTES);
            lockedUntil = Optional.of(now.plus(Duration.ofMinutes(minutes)));
        }

        return lockedUntil;
    }

    private boolean isLocked(UserCredentials account, Instant now) {
        return account.getLockedUntil().map(lockedUntil -> lockedUntil.isAfter(now)).orElse(false);
    }

    private UserCredentials byId(long userId) {
        return accounts.values().stream().filter(account -> account.getId() == userId).findFirst()
                .orElseThrow(IllegalStateException::new);
    }

    private UserCredentials copyOf(UserCredentials account, int attempts, Optional<Instant> lockedUntil) {
        return new UserCredentials(account.getId(), account.getUsername(), account.getRole(),
                account.getStoredPassword(), attempts, lockedUntil, account.isActive());
    }

    private void add(UserCredentials account) {
        accounts.put(account.getUsername(), account);
    }

    private static StoredPassword storedPasswordOf(String password) throws GeneralSecurityException {
        PBEKeySpec specification = new PBEKeySpec(password.toCharArray(), SALT, StoredPassword.MIN_ITERATIONS,
                HASH_BITS);
        byte[] hash = SecretKeyFactory.getInstance(ALGORITHM).generateSecret(specification).getEncoded();

        return new StoredPassword(hash, SALT, StoredPassword.MIN_ITERATIONS);
    }
}
