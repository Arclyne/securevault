package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.TotpCode;
import mx.uv.fei.securevault.core.domain.Username;


public final class TotpConfirmation {

    private static final Map<TotpCheck, ConfirmationOutcome> UNCOUNTED_OUTCOMES = uncountedOutcomes();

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

    public ConfirmationOutcome confirm(Username username, TotpCode code)
            throws SQLException, GeneralSecurityException {
        Optional<UserCredentials> account = store.findCredentials(username);
        ConfirmationOutcome outcome = ConfirmationOutcome.UNKNOWN_USER;
        if (account.isPresent()) {
            outcome = confirmFor(account.get(), code);
        }

        return outcome;
    }

    private ConfirmationOutcome confirmFor(UserCredentials account, TotpCode code)
            throws SQLException, GeneralSecurityException {
        Instant now = clock.instant();
        ConfirmationOutcome outcome;
        if (!account.isActive()) {
            outcome = ConfirmationOutcome.INACTIVE;
        } else if (account.isLockedAt(now)) {
            outcome = ConfirmationOutcome.LOCKED;
        } else {
            outcome = conclude(account, now, secondFactorCheck.check(account, code, now));
        }

        return outcome;
    }

    private ConfirmationOutcome conclude(UserCredentials account, Instant now, TotpCheck check)
            throws SQLException {
        ConfirmationOutcome outcome = UNCOUNTED_OUTCOMES.get(check);
        if (outcome == null) {
            outcome = countFailure(account, now, check);
        }

        return outcome;
    }

    private ConfirmationOutcome countFailure(UserCredentials account, Instant now, TotpCheck check)
            throws SQLException {
        AttemptCount count = failedAttempts.record(account, now);
        ConfirmationOutcome outcome = ConfirmationOutcome.BAD_TOTP;
        if (check == TotpCheck.UNREADABLE_SECRET) {
            outcome = ConfirmationOutcome.UNREADABLE_TOTP_SECRET;
        }
        if (count == AttemptCount.LOCKED_NOW) {
            outcome = ConfirmationOutcome.ACCOUNT_LOCKED;
        } else if (count == AttemptCount.ALREADY_LOCKED) {
            outcome = ConfirmationOutcome.LOCKED;
        }

        return outcome;
    }

    private static Map<TotpCheck, ConfirmationOutcome> uncountedOutcomes() {
        Map<TotpCheck, ConfirmationOutcome> outcomes = new EnumMap<>(TotpCheck.class);
        outcomes.put(TotpCheck.ACCEPTED, ConfirmationOutcome.CONFIRMED);
        outcomes.put(TotpCheck.NOT_RECORDED, ConfirmationOutcome.CODE_ALREADY_USED);

        return Collections.unmodifiableMap(outcomes);
    }
}
