package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.TotpCode;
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
    private final SecondFactorCheck secondFactorCheck;
    private final FailedAttemptRecorder failedAttempts;
    private final Clock clock;

    public LoginService(CredentialStore store, PasswordHasher hasher, SecondFactor secondFactor, Clock clock) {
        this.store = store;
        this.hasher = hasher;
        this.secondFactorCheck = new SecondFactorCheck(store, secondFactor);
        this.failedAttempts = new FailedAttemptRecorder(store);
        this.clock = clock;
    }

    public LoginResult login(Username username, Password password, TotpCode code)
            throws SQLException, GeneralSecurityException {
        Optional<UserCredentials> account = store.findCredentials(username);
        StoredPassword storedPassword = account.map(UserCredentials::getStoredPassword).orElse(DECOY_PASSWORD);
        PasswordCheck check = hasher.verify(password, storedPassword);
        LoginOutcome outcome = LoginOutcome.UNKNOWN_USER;
        if (check == PasswordCheck.BUSY) {
            outcome = LoginOutcome.BUSY;
        } else if (account.isPresent()) {
            outcome = decide(account.get(), check, code);
        }

        return LoginResult.of(outcome, account);
    }

    private LoginOutcome decide(UserCredentials account, PasswordCheck check, TotpCode code)
            throws SQLException, GeneralSecurityException {
        Instant now = clock.instant();
        LoginOutcome outcome;
        if (!account.isActive()) {
            outcome = LoginOutcome.INACTIVE;
        } else if (account.isLockedAt(now)) {
            outcome = LoginOutcome.LOCKED;
        } else if (check != PasswordCheck.MATCH) {
            outcome = registerFailure(account, now, LoginOutcome.BAD_PASSWORD);
        } else {
            outcome = conclude(account, now, secondFactorCheck.check(account, code, now));
        }

        return outcome;
    }

    private LoginOutcome conclude(UserCredentials account, Instant now, TotpCheck check) throws SQLException {
        LoginOutcome outcome;
        if (check == TotpCheck.ACCEPTED) {
            outcome = admit(account, now);
        } else {
            outcome = registerFailure(account, now, failureOf(check));
        }

        return outcome;
    }

    private LoginOutcome registerFailure(UserCredentials account, Instant now, LoginOutcome failure)
            throws SQLException {
        AttemptCount count = failedAttempts.record(account, now);
        LoginOutcome outcome = failure;
        if (count == AttemptCount.LOCKED_NOW) {
            outcome = LoginOutcome.ACCOUNT_LOCKED;
        } else if (count == AttemptCount.ALREADY_LOCKED) {
            outcome = LoginOutcome.LOCKED;
        }

        return outcome;
    }

    private static LoginOutcome failureOf(TotpCheck check) {
        LoginOutcome failure = LoginOutcome.BAD_TOTP;
        if (check == TotpCheck.UNREADABLE_SECRET) {
            failure = LoginOutcome.UNREADABLE_TOTP_SECRET;
        }

        return failure;
    }

    private LoginOutcome admit(UserCredentials account, Instant now) throws SQLException {
        LoginOutcome outcome = LoginOutcome.LOCKED;
        if (store.recordSuccessfulLogin(account.getId(), now)) {
            outcome = LoginOutcome.SUCCESS;
        }

        return outcome;
    }
}
