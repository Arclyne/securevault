package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.List;


public interface OrderIntegrity {

    List<OrderVerdict> verifyAll() throws SQLException, GeneralSecurityException;
}
