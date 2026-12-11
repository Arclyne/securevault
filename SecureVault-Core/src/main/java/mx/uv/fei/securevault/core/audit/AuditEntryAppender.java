package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;


public interface AuditEntryAppender {

    String append(AuditLogEntry entry) throws SQLException, IOException, GeneralSecurityException;

    <E extends Exception> String appendAfter(AuditedTransaction<E> transaction)
            throws SQLException, IOException, GeneralSecurityException, E;
}
