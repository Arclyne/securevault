package mx.uv.fei.securevault.core.user;


import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Calendar;
import java.util.Optional;
import java.util.TimeZone;

import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.StoredPassword;


public final class UserRepository {

    private static final String SQL_FIND_CREDENTIALS_BY_USERNAME =
            "SELECT u.id, u.usuario, r.nombre, u.password_hash, u.password_sal, u.password_iteraciones, "
                    + "u.intentos_fallidos, u.bloqueado_hasta, u.activo "
                    + "FROM usuarios u JOIN roles r ON r.id = u.rol_id WHERE u.usuario = ?";
    private static final String UTC_ZONE = "UTC";
    private static final String UNKNOWN_ROLE_MESSAGE = "Unknown role in the users table";
    private static final int USERNAME_PARAMETER = 1;
    private static final String ID_COLUMN = "id";
    private static final String USERNAME_COLUMN = "usuario";
    private static final String ROLE_COLUMN = "nombre";
    private static final String HASH_COLUMN = "password_hash";
    private static final String SALT_COLUMN = "password_sal";
    private static final String ITERATIONS_COLUMN = "password_iteraciones";
    private static final String FAILED_ATTEMPTS_COLUMN = "intentos_fallidos";
    private static final String LOCKED_UNTIL_COLUMN = "bloqueado_hasta";
    private static final String ACTIVE_COLUMN = "activo";

    private final DatabaseConnectionFactory connectionFactory;

    public UserRepository(DatabaseConnectionFactory connectionFactory) {
        this.connectionFactory = connectionFactory;
    }

    public Optional<UserCredentials> findCredentials(Username username) throws SQLException {
        Optional<UserCredentials> credentials = Optional.empty();
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_FIND_CREDENTIALS_BY_USERNAME)) {
            statement.setString(USERNAME_PARAMETER, username.getValue());
            try (ResultSet rows = statement.executeQuery()) {
                if (rows.next()) {
                    credentials = Optional.of(readCredentials(rows));
                }
            }
        }

        return credentials;
    }

    private UserCredentials readCredentials(ResultSet row) throws SQLException {
        StoredPassword storedPassword = new StoredPassword(row.getBytes(HASH_COLUMN), row.getBytes(SALT_COLUMN),
                row.getInt(ITERATIONS_COLUMN));

        return new UserCredentials(row.getLong(ID_COLUMN), Username.of(row.getString(USERNAME_COLUMN)),
                readRole(row), storedPassword, row.getInt(FAILED_ATTEMPTS_COLUMN), readLockedUntil(row),
                row.getBoolean(ACTIVE_COLUMN));
    }

    private Role readRole(ResultSet row) throws SQLException {
        return Role.fromDatabaseValue(row.getString(ROLE_COLUMN))
                .orElseThrow(() -> new IllegalStateException(UNKNOWN_ROLE_MESSAGE));
    }

    private Optional<Instant> readLockedUntil(ResultSet row) throws SQLException {
        Calendar utc = Calendar.getInstance(TimeZone.getTimeZone(UTC_ZONE));
        Timestamp lockedUntil = row.getTimestamp(LOCKED_UNTIL_COLUMN, utc);

        return Optional.ofNullable(lockedUntil).map(Timestamp::toInstant);
    }
}
