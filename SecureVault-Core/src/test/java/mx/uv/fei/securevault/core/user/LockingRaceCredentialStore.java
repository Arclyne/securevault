package mx.uv.fei.securevault.core.user;


import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;


public final class LockingRaceCredentialStore implements CredentialStore {

    private final InMemoryCredentialStore delegate;
    private final Instant lockedUntil;

    public LockingRaceCredentialStore(InMemoryCredentialStore delegate, Instant lockedUntil) {
        this.delegate = delegate;
        this.lockedUntil = lockedUntil;
    }

    @Override
    public Optional<UserCredentials> findCredentials(Username username) {
        Optional<UserCredentials> snapshot = delegate.findCredentials(username);
        delegate.lockUntil(username.getValue(), lockedUntil);

        return snapshot;
    }

    @Override
    public Optional<Integer> recordFailedLogin(long userId, Instant now) {
        return delegate.recordFailedLogin(userId, now);
    }

    @Override
    public boolean recordSuccessfulLogin(long userId, Instant now) {
        return delegate.recordSuccessfulLogin(userId, now);
    }

    @Override
    public boolean recordTotpStep(long userId, long step, Instant now) {
        return delegate.recordTotpStep(userId, step, now);
    }
}
