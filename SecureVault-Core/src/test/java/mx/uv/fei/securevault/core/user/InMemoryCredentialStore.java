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
import mx.uv.fei.securevault.core.security.TestTotp;


public final class InMemoryCredentialStore implements CredentialStore {

    public static final String ACTIVE_USER = "operador1";
    public static final String INACTIVE_USER = "operador9";
    public static final String USER_WITHOUT_TOTP = "operador2";
    public static final String USER_WITH_COPIED_SECRET = "operador3";
    public static final String AUTHORIZER = "autorizador1";
    public static final long AUTHORIZER_ID = 5L;
    public static final String PASSWORD = "Operador1#2026";
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int HASH_BITS = 256;
    private static final byte[] SALT = new byte[StoredPassword.SALT_LENGTH];

    private final Map<Username, UserCredentials> accounts = new HashMap<>();
    private final Map<Long, Long> lastTotpSteps = new HashMap<>();
    private boolean loseNextSuccessRace;
    private int totpStepRequests;

    public InMemoryCredentialStore() throws GeneralSecurityException {
        StoredPassword storedPassword = storedPasswordOf(PASSWORD);
        add(new UserCredentials(1L, Username.of(ACTIVE_USER), Role.OPERATOR, storedPassword, 0,
                Optional.empty(), true, Optional.of(TestTotp.sealedSecretFor(Username.of(ACTIVE_USER)))));
        add(new UserCredentials(2L, Username.of(INACTIVE_USER), Role.OPERATOR, storedPassword, 0,
                Optional.empty(), false, Optional.of(TestTotp.sealedSecretFor(Username.of(INACTIVE_USER)))));
        add(new UserCredentials(3L, Username.of(USER_WITHOUT_TOTP), Role.OPERATOR, storedPassword, 0,
                Optional.empty(), true, Optional.empty()));
        add(new UserCredentials(4L, Username.of(USER_WITH_COPIED_SECRET), Role.OPERATOR, storedPassword, 0,
                Optional.empty(), true, Optional.of(TestTotp.sealedSecretFor(Username.of(ACTIVE_USER)))));
        add(new UserCredentials(AUTHORIZER_ID, Username.of(AUTHORIZER), Role.AUTHORIZER, storedPassword, 0,
                Optional.empty(), true, Optional.of(TestTotp.sealedSecretFor(Username.of(AUTHORIZER)))));
    }

    @Override
    public synchronized Optional<UserCredentials> findCredentials(Username username) {
        return Optional.ofNullable(accounts.get(username));
    }

    @Override
    public synchronized Optional<Integer> recordFailedLogin(long userId, Instant now) {
        UserCredentials account = byId(userId);
        Optional<Integer> failedAttempts = Optional.empty();
        if (canUpdate(account, now)) {
            int attempts = account.getFailedAttempts() + 1;
            add(copyOf(account, attempts, lockFor(attempts, now).map(Optional::of).orElse(account.getLockedUntil())));
            failedAttempts = Optional.of(attempts);
        }

        return failedAttempts;
    }

    @Override
    public synchronized boolean recordSuccessfulLogin(long userId, Instant now) {
        UserCredentials account = byId(userId);
        boolean updated = canUpdate(account, now) && !loseNextSuccessRace;
        if (updated) {
            add(copyOf(account, 0, Optional.empty()));
        }
        loseNextSuccessRace = false;

        return updated;
    }

    @Override
    public synchronized boolean recordTotpStep(long userId, long step) {
        totpStepRequests++;
        boolean updated = byId(userId).isActive() && lastTotpSteps.getOrDefault(userId, Long.MIN_VALUE) < step;
        if (updated) {
            lastTotpSteps.put(userId, step);
        }

        return updated;
    }

    public synchronized void lockUntil(String username, Instant lockedUntil) {
        UserCredentials account = accounts.get(Username.of(username));
        add(copyOf(account, account.getFailedAttempts(), Optional.of(lockedUntil)));
    }

    public synchronized int getTotpStepRequests() {
        return totpStepRequests;
    }

    public synchronized void loseNextSuccessRace() {
        loseNextSuccessRace = true;
    }

    private boolean canUpdate(UserCredentials account, Instant now) {
        return account.isActive() && !isLocked(account, now);
    }

    private Optional<Instant> lockFor(int attempts, Instant now) {
        Optional<Instant> lockedUntil = Optional.empty();
        if (LockoutPolicy.locksAccount(attempts)) {
            long minutes = Math.min(1L << Math.min(attempts - LockoutPolicy.LOCK_THRESHOLD,
                    LockoutPolicy.MAX_LOCK_EXPONENT), LockoutPolicy.MAX_LOCK_MINUTES);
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
                account.getStoredPassword(), attempts, lockedUntil, account.isActive(),
                account.getEncryptedTotpSecret());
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
