package mx.uv.fei.securevault.core.session;


import java.sql.SQLException;


public interface RevocationStore {

    boolean isRevoked(String tokenId) throws SQLException;

    boolean revoke(SessionClaims claims) throws SQLException;
}
