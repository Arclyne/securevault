package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;


public interface OrderCatalog {

    PendingOrders pending() throws SQLException, GeneralSecurityException;

    Optional<OpenedOrder> find(Folio folio) throws OrderTamperedException, SQLException, GeneralSecurityException;
}
