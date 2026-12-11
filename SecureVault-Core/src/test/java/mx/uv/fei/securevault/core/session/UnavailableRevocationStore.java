package mx.uv.fei.securevault.core.session;


import java.sql.SQLException;


public final class UnavailableRevocationStore implements RevocationStore {

    private static final String UNAVAILABLE_MESSAGE = "Database unavailable";

    @Override
    public boolean isRevoked(String tokenId) throws SQLException {
        throw new SQLException(UNAVAILABLE_MESSAGE);
    }

    @Override
    public boolean revoke(SessionClaims claims) throws SQLException {
        throw new SQLException(UNAVAILABLE_MESSAGE);
    }
}
