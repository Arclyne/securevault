package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;


public interface DecisionWrite {

    Folio getFolio();

    Decision getDecision();

    OrderTimestamp getDecidedAt();

    void writeTo(Connection connection) throws SQLException, GeneralSecurityException, OrderRefusedException;
}
