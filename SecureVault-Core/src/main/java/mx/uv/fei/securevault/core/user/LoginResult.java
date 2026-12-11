package mx.uv.fei.securevault.core.user;


import java.util.Optional;


public final class LoginResult {

    private final LoginOutcome outcome;
    private final Optional<AccountSummary> account;

    private LoginResult(LoginOutcome outcome, Optional<AccountSummary> account) {
        this.outcome = outcome;
        this.account = account;
    }

    public static LoginResult of(LoginOutcome outcome, Optional<UserCredentials> credentials) {
        return new LoginResult(outcome, credentials.map(found -> new AccountSummary(found.getId(), found.getUsername(),
                found.getRole())));
    }

    public LoginOutcome getOutcome() {
        return outcome;
    }

    public Optional<AccountSummary> getAccount() {
        return account;
    }
}
