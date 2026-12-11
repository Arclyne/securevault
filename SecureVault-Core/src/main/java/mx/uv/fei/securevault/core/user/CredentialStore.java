package mx.uv.fei.securevault.core.user;


import java.sql.SQLException;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Username;


public interface CredentialStore {

    Optional<UserCredentials> findCredentials(Username username) throws SQLException;

    Optional<Integer> recordFailedLogin(long userId, Instant now) throws SQLException;

    boolean recordSuccessfulLogin(long userId, Instant now) throws SQLException;

    boolean recordTotpStep(long userId, long step, Instant now) throws SQLException;
}
