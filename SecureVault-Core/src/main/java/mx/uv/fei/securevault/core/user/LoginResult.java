package mx.uv.fei.securevault.core.user;


import java.util.Optional;


public final class LoginResult {

    private final LoginOutcome outcome;
    private final Optional<UserCredentials> account;

    public LoginResult(LoginOutcome outcome, Optional<UserCredentials> account) {
        this.outcome = outcome;
        this.account = account;
    }

    public LoginOutcome getOutcome() {
        return outcome;
    }

    public Optional<UserCredentials> getAccount() {
        return account;
    }
}
