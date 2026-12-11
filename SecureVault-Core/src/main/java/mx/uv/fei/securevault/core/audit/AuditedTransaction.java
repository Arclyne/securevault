package mx.uv.fei.securevault.core.audit;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;


public interface AuditedTransaction<E extends Exception> {

    AuditLogEntry run(Connection connection) throws SQLException, GeneralSecurityException, E;
}
