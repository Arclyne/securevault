package mx.uv.fei.securevault.core.user;


import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;


public final class UnreadableRoleCredentialStore implements CredentialStore {

    private static final String UNKNOWN_ROLE_MESSAGE = "Unknown role in database";

    @Override
    public Optional<UserCredentials> findCredentials(Username username) {
        throw new IllegalStateException(UNKNOWN_ROLE_MESSAGE);
    }

    @Override
    public Optional<Integer> recordFailedLogin(long userId, Instant now) {
        return Optional.empty();
    }

    @Override
    public boolean recordSuccessfulLogin(long userId, Instant now) {
        return false;
    }

    @Override
    public boolean recordTotpStep(long userId, long step, Instant now) {
        return false;
    }
}
