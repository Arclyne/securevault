package mx.uv.fei.securevault.core.user;


import java.sql.SQLException;
import java.time.Instant;
import java.util.Optional;


final class FailedAttemptRecorder {

    private final CredentialStore store;

    FailedAttemptRecorder(CredentialStore store) {
        this.store = store;
    }

    AttemptCount record(UserCredentials account, Instant now) throws SQLException {
        Optional<Integer> failedAttempts = store.recordFailedLogin(account.getId(), now);
        AttemptCount count = AttemptCount.ALREADY_LOCKED;
        if (failedAttempts.isPresent()) {
            count = AttemptCount.COUNTED;
            if (LockoutPolicy.locksAccount(failedAttempts.get())) {
                count = AttemptCount.LOCKED_NOW;
            }
        }

        return count;
    }
}
