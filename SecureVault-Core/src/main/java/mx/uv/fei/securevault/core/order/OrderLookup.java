package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;


interface OrderLookup {

    List<StoredSummary> findPending(Connection connection, int limit) throws SQLException;

    Optional<StoredOrder> findByFolio(Connection connection, Folio folio) throws SQLException;
}
