package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;

import mx.uv.fei.securevault.core.session.SessionClaims;


interface OrderStore {

    Optional<RequesterAccount> findRequester(Connection connection, SessionClaims session) throws SQLException;

    void insert(Connection connection, long requesterId, SealedOrder order) throws SQLException, OrderRefusedException;

    boolean recordDecision(Connection connection, long authorizerId, SignedDecision decision) throws SQLException;
}
