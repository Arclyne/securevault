package mx.uv.fei.securevault.core.session;


import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Timestamp;
import java.util.Calendar;
import java.util.TimeZone;

import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;


public final class RevokedTokenRepository implements RevocationStore {

    private static final String SQL_IS_REVOKED = "SELECT 1 FROM tokens_revocados WHERE jti = ?";
    private static final String SQL_REVOKE =
            "INSERT INTO tokens_revocados (jti, usuario_id, expira_en) VALUES (?, ?, ?)";
    private static final int TOKEN_ID_PARAMETER = 1;
    private static final int USER_ID_PARAMETER = 2;
    private static final int EXPIRES_AT_PARAMETER = 3;
    private static final int DUPLICATE_KEY_ERROR = 1062;
    private static final String UTC_ZONE = "UTC";

    private final DatabaseConnectionFactory connectionFactory;

    public RevokedTokenRepository(DatabaseConnectionFactory connectionFactory) {
        this.connectionFactory = connectionFactory;
    }

    @Override
    public boolean isRevoked(String tokenId) throws SQLException {
        boolean revoked;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_IS_REVOKED)) {
            statement.setString(TOKEN_ID_PARAMETER, tokenId);
            try (ResultSet row = statement.executeQuery()) {
                revoked = row.next();
            }
        }

        return revoked;
    }

    @Override
    public boolean revoke(SessionClaims claims) throws SQLException {
        boolean inserted = true;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_REVOKE)) {
            statement.setString(TOKEN_ID_PARAMETER, claims.getTokenId());
            statement.setLong(USER_ID_PARAMETER, claims.getUserId());
            statement.setTimestamp(EXPIRES_AT_PARAMETER, Timestamp.from(claims.getExpiresAt()), utcCalendar());
            statement.executeUpdate();
        } catch (SQLIntegrityConstraintViolationException e) {
            if (e.getErrorCode() != DUPLICATE_KEY_ERROR) {
                throw e;
            }
            inserted = false;
        }

        return inserted;
    }

    private Calendar utcCalendar() {
        return Calendar.getInstance(TimeZone.getTimeZone(UTC_ZONE));
    }
}
