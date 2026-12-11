package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;


interface OrderAuditLookup {

    List<Long> findOrderIds(Connection connection) throws SQLException;

    Optional<AuditedOrder> findForAudit(Connection connection, long orderId) throws SQLException;
}
