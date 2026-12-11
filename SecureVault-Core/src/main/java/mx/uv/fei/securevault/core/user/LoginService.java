package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.PasswordCheck;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.StoredPassword;


public final class LoginService {

    static final int DECOY_ITERATIONS = PasswordHasher.DEFAULT_ITERATIONS;
    private static final StoredPassword DECOY_PASSWORD = new StoredPassword(
            new byte[StoredPassword.HASH_LENGTH], new byte[StoredPassword.SALT_LENGTH],
            DECOY_ITERATIONS);

    private final CredentialStore store;
    private final PasswordHasher hasher;
    private final Clock clock;

    public LoginService(CredentialStore store, PasswordHasher hasher, Clock clock) {
        this.store = store;
        this.hasher = hasher;
        this.clock = clock;
    }

    public LoginResult login(Username username, Password password) throws SQLException, GeneralSecurityException {
        Optional<UserCredentials> account = store.findCredentials(username);
        StoredPassword storedPassword = account.map(UserCredentials::getStoredPassword).orElse(DECOY_PASSWORD);
        PasswordCheck check = hasher.verify(password, storedPassword);
        Instant now = clock.instant();
        LoginOutcome outcome = LoginOutcome.UNKNOWN_USER;
        if (check == PasswordCheck.BUSY) {
            outcome = LoginOutcome.BUSY;
        } else if (account.isPresent()) {
            outcome = decide(account.get(), check, now);
        }

        return LoginResult.of(outcome, account);
    }

    private LoginOutcome decide(UserCredentials account, PasswordCheck check, Instant now) throws SQLException {
        LoginOutcome outcome;
        if (!account.isActive()) {
            outcome = LoginOutcome.INACTIVE;
        } else if (isLocked(account, now)) {
            outcome = LoginOutcome.LOCKED;
        } else if (check == PasswordCheck.MATCH) {
            outcome = admit(account, now);
        } else {
            outcome = registerFailure(account, now);
        }

        return outcome;
    }

    private boolean isLocked(UserCredentials account, Instant now) {
        return account.getLockedUntil().map(lockedUntil -> lockedUntil.isAfter(now)).orElse(false);
    }

    private LoginOutcome admit(UserCredentials account, Instant now) throws SQLException {
        LoginOutcome outcome = LoginOutcome.LOCKED;
        if (store.recordSuccessfulLogin(account.getId(), now)) {
            outcome = LoginOutcome.SUCCESS;
        }

        return outcome;
    }

    private LoginOutcome registerFailure(UserCredentials account, Instant now) throws SQLException {
        return store.recordFailedLogin(account.getId(), now).map(this::outcomeOfFailure).orElse(LoginOutcome.LOCKED);
    }

    private LoginOutcome outcomeOfFailure(int failedAttempts) {
        LoginOutcome outcome = LoginOutcome.BAD_PASSWORD;
        if (LockoutPolicy.locksAccount(failedAttempts)) {
            outcome = LoginOutcome.ACCOUNT_LOCKED;
        }

        return outcome;
    }
}
