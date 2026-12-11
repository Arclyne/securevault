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


public final class UserRepository implements CredentialStore {

    private static final String SQL_FIND_CREDENTIALS_BY_USERNAME =
            "SELECT u.id, r.nombre, u.password_hash, u.password_sal, u.password_iteraciones, "
                    + "u.intentos_fallidos, u.bloqueado_hasta, u.activo, u.totp_secreto_cifrado "
                    + "FROM usuarios u JOIN roles r ON r.id = u.rol_id WHERE u.usuario = ?";
    private static final String SQL_RECORD_FAILED_LOGIN =
            "UPDATE usuarios SET intentos_fallidos = LAST_INSERT_ID(intentos_fallidos + 1), "
                    + "bloqueado_hasta = CASE WHEN intentos_fallidos >= ? "
                    + "THEN TIMESTAMPADD(MINUTE, LEAST(1 << LEAST(intentos_fallidos - ?, ?), ?), ?) "
                    + "ELSE bloqueado_hasta END "
                    + "WHERE id = ? AND activo = 1 AND (bloqueado_hasta IS NULL OR bloqueado_hasta <= ?)";
    private static final String SQL_READ_UPDATED_ATTEMPTS = "SELECT LAST_INSERT_ID()";
    private static final String SQL_RECORD_SUCCESSFUL_LOGIN =
            "UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL "
                    + "WHERE id = ? AND activo = 1 AND (bloqueado_hasta IS NULL OR bloqueado_hasta <= ?)";
    private static final String SQL_RECORD_TOTP_STEP =
            "UPDATE usuarios SET totp_ultimo_paso = ? "
                    + "WHERE id = ? AND activo = 1 AND (totp_ultimo_paso IS NULL OR totp_ultimo_paso < ?) "
                    + "AND (bloqueado_hasta IS NULL OR bloqueado_hasta <= ?)";
    private static final String UTC_ZONE = "UTC";
    private static final int FAILED_THRESHOLD_PARAMETER = 1;
    private static final int FAILED_EXPONENT_BASE_PARAMETER = 2;
    private static final int FAILED_MAX_EXPONENT_PARAMETER = 3;
    private static final int FAILED_MAX_MINUTES_PARAMETER = 4;
    private static final int FAILED_LOCK_START_PARAMETER = 5;
    private static final int FAILED_USER_ID_PARAMETER = 6;
    private static final int FAILED_NOW_PARAMETER = 7;
    private static final int UPDATED_ATTEMPTS_COLUMN = 1;
    private static final int SUCCESS_USER_ID_PARAMETER = 1;
    private static final int SUCCESS_NOW_PARAMETER = 2;
    private static final int TOTP_STEP_PARAMETER = 1;
    private static final int TOTP_USER_ID_PARAMETER = 2;
    private static final int TOTP_PREVIOUS_STEP_PARAMETER = 3;
    private static final int TOTP_NOW_PARAMETER = 4;
    private static final int ONE_ROW = 1;
    private static final String UNKNOWN_ROLE_MESSAGE = "Unknown role in the users table";
    private static final int USERNAME_PARAMETER = 1;
    private static final String ID_COLUMN = "id";
    private static final String ROLE_COLUMN = "nombre";
    private static final String HASH_COLUMN = "password_hash";
    private static final String SALT_COLUMN = "password_sal";
    private static final String ITERATIONS_COLUMN = "password_iteraciones";
    private static final String FAILED_ATTEMPTS_COLUMN = "intentos_fallidos";
    private static final String LOCKED_UNTIL_COLUMN = "bloqueado_hasta";
    private static final String ACTIVE_COLUMN = "activo";
    private static final String TOTP_SECRET_COLUMN = "totp_secreto_cifrado";

    private final DatabaseConnectionFactory connectionFactory;

    public UserRepository(DatabaseConnectionFactory connectionFactory) {
        this.connectionFactory = connectionFactory;
    }

    @Override
    public Optional<UserCredentials> findCredentials(Username username) throws SQLException {
        Optional<UserCredentials> credentials = Optional.empty();
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_FIND_CREDENTIALS_BY_USERNAME)) {
            statement.setString(USERNAME_PARAMETER, username.getValue());
            try (ResultSet rows = statement.executeQuery()) {
                if (rows.next()) {
                    credentials = Optional.of(readCredentials(rows, username));
                }
            }
        }

        return credentials;
    }

    @Override
    public Optional<Integer> recordFailedLogin(long userId, Instant now) throws SQLException {
        Optional<Integer> failedAttempts = Optional.empty();
        try (Connection connection = connectionFactory.open()) {
            if (incrementFailedAttempts(connection, userId, now)) {
                failedAttempts = Optional.of(readUpdatedAttempts(connection));
            }
        }

        return failedAttempts;
    }

    @Override
    public boolean recordSuccessfulLogin(long userId, Instant now) throws SQLException {
        int updatedRows;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_RECORD_SUCCESSFUL_LOGIN)) {
            statement.setLong(SUCCESS_USER_ID_PARAMETER, userId);
            statement.setTimestamp(SUCCESS_NOW_PARAMETER, Timestamp.from(now), utcCalendar());
            updatedRows = statement.executeUpdate();
        }

        return updatedRows == ONE_ROW;
    }

    @Override
    public boolean recordTotpStep(long userId, long step, Instant now) throws SQLException {
        int updatedRows;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_RECORD_TOTP_STEP)) {
            statement.setLong(TOTP_STEP_PARAMETER, step);
            statement.setLong(TOTP_USER_ID_PARAMETER, userId);
            statement.setLong(TOTP_PREVIOUS_STEP_PARAMETER, step);
            statement.setTimestamp(TOTP_NOW_PARAMETER, Timestamp.from(now), utcCalendar());
            updatedRows = statement.executeUpdate();
        }

        return updatedRows == ONE_ROW;
    }

    private boolean incrementFailedAttempts(Connection connection, long userId, Instant now) throws SQLException {
        int updatedRows;
        Calendar utc = utcCalendar();
        Timestamp timestamp = Timestamp.from(now);
        try (PreparedStatement statement = connection.prepareStatement(SQL_RECORD_FAILED_LOGIN)) {
            statement.setInt(FAILED_THRESHOLD_PARAMETER, LockoutPolicy.LOCK_THRESHOLD);
            statement.setInt(FAILED_EXPONENT_BASE_PARAMETER, LockoutPolicy.LOCK_THRESHOLD);
            statement.setInt(FAILED_MAX_EXPONENT_PARAMETER, LockoutPolicy.MAX_LOCK_EXPONENT);
            statement.setInt(FAILED_MAX_MINUTES_PARAMETER, LockoutPolicy.MAX_LOCK_MINUTES);
            statement.setTimestamp(FAILED_LOCK_START_PARAMETER, timestamp, utc);
            statement.setLong(FAILED_USER_ID_PARAMETER, userId);
            statement.setTimestamp(FAILED_NOW_PARAMETER, timestamp, utc);
            updatedRows = statement.executeUpdate();
        }

        return updatedRows == ONE_ROW;
    }

    private int readUpdatedAttempts(Connection connection) throws SQLException {
        int failedAttempts;
        try (PreparedStatement statement = connection.prepareStatement(SQL_READ_UPDATED_ATTEMPTS);
             ResultSet rows = statement.executeQuery()) {
            rows.next();
            failedAttempts = rows.getInt(UPDATED_ATTEMPTS_COLUMN);
        }

        return failedAttempts;
    }

    private UserCredentials readCredentials(ResultSet row, Username username) throws SQLException {
        StoredPassword storedPassword = new StoredPassword(row.getBytes(HASH_COLUMN), row.getBytes(SALT_COLUMN),
                row.getInt(ITERATIONS_COLUMN));

        return new UserCredentials(row.getLong(ID_COLUMN), username, readRole(row), storedPassword,
                row.getInt(FAILED_ATTEMPTS_COLUMN), readLockedUntil(row), row.getBoolean(ACTIVE_COLUMN),
                Optional.ofNullable(row.getBytes(TOTP_SECRET_COLUMN)));
    }

    private Role readRole(ResultSet row) throws SQLException {
        return Role.fromDatabaseValue(row.getString(ROLE_COLUMN))
                .orElseThrow(() -> new IllegalStateException(UNKNOWN_ROLE_MESSAGE));
    }

    private Optional<Instant> readLockedUntil(ResultSet row) throws SQLException {
        Timestamp lockedUntil = row.getTimestamp(LOCKED_UNTIL_COLUMN, utcCalendar());

        return Optional.ofNullable(lockedUntil).map(Timestamp::toInstant);
    }

    private Calendar utcCalendar() {
        return Calendar.getInstance(TimeZone.getTimeZone(UTC_ZONE));
    }
}
