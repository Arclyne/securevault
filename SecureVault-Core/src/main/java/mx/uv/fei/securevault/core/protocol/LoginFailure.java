package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.user.LoginOutcome;


public final class LoginFailure {

    private final LoginOutcome outcome;
    private final Optional<Username> knownUsername;

    public LoginFailure(LoginOutcome outcome, Optional<Username> knownUsername) {
        this.outcome = outcome;
        this.knownUsername = knownUsername;
    }

    public LoginOutcome getOutcome() {
        return outcome;
    }

    public Optional<Username> getKnownUsername() {
        return knownUsername;
    }
}
