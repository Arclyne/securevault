package mx.uv.fei.securevault.core.user;


import java.sql.SQLException;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;


public final class UnavailableCredentialStore implements CredentialStore {

    private static final String UNAVAILABLE_MESSAGE = "Database unavailable";

    @Override
    public Optional<UserCredentials> findCredentials(Username username) throws SQLException {
        throw new SQLException(UNAVAILABLE_MESSAGE);
    }

    @Override
    public Optional<Integer> recordFailedLogin(long userId, Instant now) throws SQLException {
        throw new SQLException(UNAVAILABLE_MESSAGE);
    }

    @Override
    public boolean recordSuccessfulLogin(long userId, Instant now) throws SQLException {
        throw new SQLException(UNAVAILABLE_MESSAGE);
    }

    @Override
    public boolean recordTotpStep(long userId, long step, Instant now) throws SQLException {
        throw new SQLException(UNAVAILABLE_MESSAGE);
    }
}
