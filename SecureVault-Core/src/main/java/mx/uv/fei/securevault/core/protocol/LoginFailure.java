package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;


public final class LoginFailure {

    private final LoginFailureReason reason;
    private final Optional<Username> knownUsername;

    public LoginFailure(LoginFailureReason reason, Optional<Username> knownUsername) {
        this.reason = reason;
        this.knownUsername = knownUsername;
    }

    public LoginFailureReason getReason() {
        return reason;
    }

    public Optional<Username> getKnownUsername() {
        return knownUsername;
    }
}
