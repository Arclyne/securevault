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

    TotpCheck check(UserCredentials account, TotpCode code, Instant now) throws SQLException, GeneralSecurityException {
        TotpCheck result;
        try {
            result = record(account, secondFactor.matchingStep(account, code, now), now);
        } catch (AEADBadTagException e) {
            result = TotpCheck.UNREADABLE_SECRET;
        }

        return result;
    }

    private TotpCheck record(UserCredentials account, Optional<Long> step, Instant now) throws SQLException {
        TotpCheck result = TotpCheck.REJECTED;
        if (step.isPresent()) {
            result = TotpCheck.NOT_RECORDED;
            if (store.recordTotpStep(account.getId(), step.get(), now)) {
                result = TotpCheck.ACCEPTED;
            }
        }

        return result;
    }
}
