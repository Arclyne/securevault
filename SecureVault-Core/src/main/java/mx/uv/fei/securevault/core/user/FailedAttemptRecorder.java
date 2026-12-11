package mx.uv.fei.securevault.core.user;


import java.sql.SQLException;
import java.time.Instant;


final class FailedAttemptRecorder {

    private final CredentialStore store;

    FailedAttemptRecorder(CredentialStore store) {
        this.store = store;
    }

    LoginOutcome record(UserCredentials account, Instant now, LoginOutcome failure) throws SQLException {
        return store.recordFailedLogin(account.getId(), now).map(attempts -> outcomeOf(attempts, failure))
                .orElse(LoginOutcome.LOCKED);
    }

    private static LoginOutcome outcomeOf(int failedAttempts, LoginOutcome failure) {
        LoginOutcome outcome = failure;
        if (LockoutPolicy.locksAccount(failedAttempts)) {
            outcome = LoginOutcome.ACCOUNT_LOCKED;
        }

        return outcome;
    }
}
