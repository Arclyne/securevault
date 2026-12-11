package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Clock;
import java.time.ZoneOffset;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.Action;
import mx.uv.fei.securevault.core.protocol.PermissionDenial;
import mx.uv.fei.securevault.core.protocol.SessionRejection;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionFailure;
import mx.uv.fei.securevault.core.session.SessionProblem;
import mx.uv.fei.securevault.core.session.TokenCodec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class AuditLogTest {

    private static final String USER = "operador1";
    private static final String TOKEN_ID = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String TRACE_ID = "0A1B2C3D";
    private static final long USER_ID = 1L;
    private static final String REVOKED_DETAIL =
            "reason=REVOKED action=LOGOUT jti=3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71 traceId=0A1B2C3D";
    private static final String MISSING_DETAIL = "reason=MISSING action=LOGOUT traceId=0A1B2C3D";
    private static final String DENIAL_DETAIL = "action=LOGOUT traceId=0A1B2C3D";
    private static final String LOGOUT_DETAIL = "reason=NONE jti=3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";

    private RecordingAuditAppender appender;
    private AuditLog auditLog;
    private SessionClaims session;

    @BeforeEach
    public void createLog() {
        appender = new RecordingAuditAppender();
        auditLog = new AuditLog(appender, Clock.fixed(TestAuditEntries.TIMESTAMP, ZoneOffset.UTC));
        session = new SessionClaims(USER_ID, Username.of(USER), Role.OPERATOR, TOKEN_ID, TestAuditEntries.TIMESTAMP,
                TestAuditEntries.TIMESTAMP.plus(TokenCodec.LIFETIME));
    }

    @Test
    public void sessionRejected_KnownSession_UsesSessionRejectedAction() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, revokedRejection(), TRACE_ID);

        assertEquals(AuditAction.SESSION_REJECTED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void sessionRejected_KnownSession_IsDenied() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, revokedRejection(), TRACE_ID);

        assertEquals(AuditResult.DENIED.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void sessionRejected_KnownSession_RecordsUser() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, revokedRejection(), TRACE_ID);

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
    }

    @Test
    public void sessionRejected_KnownSession_RecordsSourceIp() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, revokedRejection(), TRACE_ID);

        assertEquals(TestAuditEntries.SOURCE_IP, appender.onlyEntry().getSourceIp());
    }

    @Test
    public void sessionRejected_KnownSession_DetailsReasonActionTokenAndTrace() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, revokedRejection(), TRACE_ID);

        assertEquals(REVOKED_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void sessionRejected_AnonymousFailure_RecordsNoUser() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, missingRejection(), TRACE_ID);

        assertEquals(Optional.empty(), appender.onlyEntry().getUser());
    }

    @Test
    public void sessionRejected_AnonymousFailure_DetailsWithoutToken() throws Exception {
        auditLog.sessionRejected(TestAuditEntries.SOURCE_IP, missingRejection(), TRACE_ID);

        assertEquals(MISSING_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void permissionDenied_Denial_UsesPermissionDeniedAction() throws Exception {
        auditLog.permissionDenied(TestAuditEntries.SOURCE_IP, denial(), TRACE_ID);

        assertEquals(AuditAction.PERMISSION_DENIED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void permissionDenied_Denial_IsDenied() throws Exception {
        auditLog.permissionDenied(TestAuditEntries.SOURCE_IP, denial(), TRACE_ID);

        assertEquals(AuditResult.DENIED.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void permissionDenied_Denial_RecordsUser() throws Exception {
        auditLog.permissionDenied(TestAuditEntries.SOURCE_IP, denial(), TRACE_ID);

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
    }

    @Test
    public void permissionDenied_Denial_DetailsActionAndTrace() throws Exception {
        auditLog.permissionDenied(TestAuditEntries.SOURCE_IP, denial(), TRACE_ID);

        assertEquals(DENIAL_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void logoutSucceeded_Session_UsesLogoutAction() throws Exception {
        auditLog.logoutSucceeded(TestAuditEntries.SOURCE_IP, session);

        assertEquals(AuditAction.LOGOUT_SUCCEEDED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void logoutSucceeded_Session_IsSuccess() throws Exception {
        auditLog.logoutSucceeded(TestAuditEntries.SOURCE_IP, session);

        assertEquals(AuditResult.SUCCESS.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void logoutSucceeded_Session_RecordsUser() throws Exception {
        auditLog.logoutSucceeded(TestAuditEntries.SOURCE_IP, session);

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
    }

    @Test
    public void logoutSucceeded_Session_DetailsTokenId() throws Exception {
        auditLog.logoutSucceeded(TestAuditEntries.SOURCE_IP, session);

        assertEquals(LOGOUT_DETAIL, appender.onlyEntry().getDetail());
    }

    private SessionRejection revokedRejection() {
        return new SessionRejection(Action.LOGOUT, SessionFailure.forSession(SessionProblem.REVOKED, session));
    }

    private static SessionRejection missingRejection() {
        return new SessionRejection(Action.LOGOUT, SessionFailure.anonymous(SessionProblem.MISSING));
    }

    private static PermissionDenial denial() {
        return new PermissionDenial(Username.of(USER), Action.LOGOUT);
    }
}
