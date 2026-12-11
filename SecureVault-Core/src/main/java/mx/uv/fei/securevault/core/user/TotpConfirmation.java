package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;


public final class TotpConfirmation {

    private final CredentialStore store;
    private final SecondFactorCheck secondFactorCheck;
    private final FailedAttemptRecorder failedAttempts;
    private final Clock clock;

    public TotpConfirmation(CredentialStore store, SecondFactor secondFactor, Clock clock) {
        this.store = store;
        this.secondFactorCheck = new SecondFactorCheck(store, secondFactor);
        this.failedAttempts = new FailedAttemptRecorder(store);
        this.clock = clock;
    }

    public LoginOutcome confirm(Username username, TotpCode code) throws SQLException, GeneralSecurityException {
        Optional<UserCredentials> account = store.findCredentials(username);
        LoginOutcome outcome = LoginOutcome.UNKNOWN_USER;
        if (account.isPresent()) {
            outcome = confirmFor(account.get(), code);
        }

        return outcome;
    }

    private LoginOutcome confirmFor(UserCredentials account, TotpCode code)
            throws SQLException, GeneralSecurityException {
        Instant now = clock.instant();
        LoginOutcome outcome;
        if (!account.isActive()) {
            outcome = LoginOutcome.INACTIVE;
        } else if (account.isLockedAt(now)) {
            outcome = LoginOutcome.LOCKED;
        } else {
            outcome = conclude(account, now, secondFactorCheck.check(account, code, now));
        }

        return outcome;
    }

    private LoginOutcome conclude(UserCredentials account, Instant now, LoginOutcome secondFactorOutcome)
            throws SQLException {
        LoginOutcome outcome = secondFactorOutcome;
        if (secondFactorOutcome != LoginOutcome.SUCCESS) {
            outcome = failedAttempts.record(account, now, secondFactorOutcome);
        }

        return outcome;
    }
}
