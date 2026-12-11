package mx.uv.fei.securevault.core.user;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Optional;

import javax.crypto.AEADBadTagException;

import mx.uv.fei.securevault.core.domain.TotpCode;


final class SecondFactorCheck {

    private final CredentialStore store;
    private final SecondFactor secondFactor;

    SecondFactorCheck(CredentialStore store, SecondFactor secondFactor) {
        this.store = store;
        this.secondFactor = secondFactor;
    }

    LoginOutcome check(UserCredentials account, TotpCode code, Instant now)
            throws SQLException, GeneralSecurityException {
        LoginOutcome outcome = LoginOutcome.BAD_TOTP;
        try {
            Optional<Long> step = secondFactor.matchingStep(account, code, now);
            if (step.isPresent() && store.recordTotpStep(account.getId(), step.get())) {
                outcome = LoginOutcome.SUCCESS;
            }
        } catch (AEADBadTagException e) {
            outcome = LoginOutcome.UNREADABLE_TOTP_SECRET;
        }

        return outcome;
    }
}
