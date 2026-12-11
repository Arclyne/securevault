package mx.uv.fei.securevault.client.service;

import java.util.List;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.AuditEntry;
import mx.uv.fei.securevault.client.domain.IntegrityReport;
import mx.uv.fei.securevault.client.network.RequestChannel;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.UserSession;


public final class AuditService {

    private static final String LIST_AUDIT_LOG_ACTION = "LIST_AUDIT_LOG";
    private static final String VERIFY_INTEGRITY_ACTION = "VERIFY_INTEGRITY";

    private final RequestChannel connection;

    public AuditService(RequestChannel connection) {
        this.connection = connection;
    }

    public List<AuditEntry> listAuditLog(UserSession session) throws ServerCallException {
        return AuditJsonReader.entriesOf(connection.call(requestFor(LIST_AUDIT_LOG_ACTION, session)));
    }

    public IntegrityReport verifyIntegrity(UserSession session) throws ServerCallException {
        return AuditJsonReader.reportOf(connection.call(requestFor(VERIFY_INTEGRITY_ACTION, session)));
    }

    private static JsonObject requestFor(String action, UserSession session) {
        JsonObject request = new JsonObject();
        request.addProperty(SessionService.ACTION_FIELD, action);
        request.addProperty(SessionService.TOKEN_FIELD, session.getToken());

        return request;
    }
}
