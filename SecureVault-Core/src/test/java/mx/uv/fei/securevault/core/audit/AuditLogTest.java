package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.ZoneOffset;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderTampering;
import mx.uv.fei.securevault.core.order.RecordingDecisionWrite;
import mx.uv.fei.securevault.core.order.RecordingOrderWrite;
import mx.uv.fei.securevault.core.protocol.Action;
import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.DecisionRejection;
import mx.uv.fei.securevault.core.protocol.OrderRejection;
import mx.uv.fei.securevault.core.protocol.PermissionDenial;
import mx.uv.fei.securevault.core.protocol.SessionRejection;
import mx.uv.fei.securevault.core.protocol.TamperingReport;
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
    private static final String FOLIO = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    private static final String ORDER_CREATED_DETAIL = "folio=9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    private static final String ORDER_REJECTED_DETAIL =
            "reason=INVALID_SIGNATURE folio=9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d traceId=0A1B2C3D";
    private static final String ORDER_TAMPERED_DETAIL =
            "reason=DOCUMENT_HASH_MISMATCH folio=9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d traceId=0A1B2C3D";
    private static final int NO_ENTRIES = 0;
    private static final String DECISION_DETAIL =
            "folio=9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d decidedAt=2026-12-11T17:05:00.123Z";
    private static final String DECISION_REJECTED_DETAIL =
            "reason=BAD_TOTP folio=9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d traceId=0A1B2C3D";
    private static final String BAD_TOTP_REASON = "BAD_TOTP";

    private static final int VIEW_LIMIT = 200;
    private static final String VIEW_LIMIT_DETAIL = "limit=200";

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
    public void storeOrder_AcceptedWrite_UsesOrderCreatedAction() throws Exception {
        auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session, acceptedWrite());

        assertEquals(AuditAction.ORDER_CREATED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void storeOrder_AcceptedWrite_IsSuccess() throws Exception {
        auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session, acceptedWrite());

        assertEquals(AuditResult.SUCCESS.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void storeOrder_AcceptedWrite_RecordsFolio() throws Exception {
        auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session, acceptedWrite());

        assertEquals(ORDER_CREATED_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void storeOrder_AcceptedWrite_RecordsUser() throws Exception {
        auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session, acceptedWrite());

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
    }

    @Test
    public void storeOrder_AcceptedWrite_RunsWrite() throws Exception {
        RecordingOrderWrite write = acceptedWrite();
        auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session, write);

        assertTrue(write.isWritten());
    }

    @Test
    public void storeOrder_RefusedWrite_ThrowsRefusal() {
        RecordingOrderWrite write = refusedWrite();

        assertThrows(OrderRefusedException.class, () -> auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session,
                write));
    }

    @Test
    public void storeOrder_RefusedWrite_AppendsNothing() throws Exception {
        attemptOrder(refusedWrite());

        assertEquals(NO_ENTRIES, appender.entryCount());
    }

    @Test
    public void recordDecision_Approval_UsesOrderApprovedAction() throws Exception {
        auditLog.recordDecision(TestAuditEntries.SOURCE_IP, session, decisionWrite(Decision.APPROVE));

        assertEquals(AuditAction.ORDER_APPROVED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void recordDecision_Rejection_UsesOrderDeclinedAction() throws Exception {
        auditLog.recordDecision(TestAuditEntries.SOURCE_IP, session, decisionWrite(Decision.REJECT));

        assertEquals(AuditAction.ORDER_DECLINED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void recordDecision_Approval_RecordsFolioAndDecisionTime() throws Exception {
        auditLog.recordDecision(TestAuditEntries.SOURCE_IP, session, decisionWrite(Decision.APPROVE));

        assertEquals(DECISION_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void recordDecision_Approval_RunsWrite() throws Exception {
        RecordingDecisionWrite write = decisionWrite(Decision.APPROVE);
        auditLog.recordDecision(TestAuditEntries.SOURCE_IP, session, write);

        assertTrue(write.isWritten());
    }

    @Test
    public void recordDecision_RefusedWrite_AppendsNothing() throws Exception {
        RecordingDecisionWrite write = new RecordingDecisionWrite(Folio.of(FOLIO), Decision.APPROVE,
                Optional.of(OrderRefusal.ORDER_NOT_PENDING));
        attemptDecision(write);

        assertEquals(NO_ENTRIES, appender.entryCount());
    }

    @Test
    public void auditLogViewed_AnySession_UsesAuditLogViewedAction() throws Exception {
        auditLog.auditLogViewed(TestAuditEntries.SOURCE_IP, session, VIEW_LIMIT);

        assertEquals(AuditAction.AUDIT_LOG_VIEWED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void auditLogViewed_AnySession_RecordsViewer() throws Exception {
        auditLog.auditLogViewed(TestAuditEntries.SOURCE_IP, session, VIEW_LIMIT);

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
    }

    @Test
    public void auditLogViewed_AnySession_RecordsSourceIp() throws Exception {
        auditLog.auditLogViewed(TestAuditEntries.SOURCE_IP, session, VIEW_LIMIT);

        assertEquals(TestAuditEntries.SOURCE_IP, appender.onlyEntry().getSourceIp());
    }

    @Test
    public void auditLogViewed_AnySession_RecordsSuccess() throws Exception {
        auditLog.auditLogViewed(TestAuditEntries.SOURCE_IP, session, VIEW_LIMIT);

        assertEquals(AuditResult.SUCCESS.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void auditLogViewed_AnySession_RecordsLimit() throws Exception {
        auditLog.auditLogViewed(TestAuditEntries.SOURCE_IP, session, VIEW_LIMIT);

        assertEquals(VIEW_LIMIT_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void decisionRejected_BadTotp_UsesDecisionRejectedAction() throws Exception {
        auditLog.decisionRejected(TestAuditEntries.SOURCE_IP, badTotpRejection(), TRACE_ID);

        assertEquals(AuditAction.DECISION_REJECTED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void decisionRejected_BadTotp_RecordsReasonFolioAndTrace() throws Exception {
        auditLog.decisionRejected(TestAuditEntries.SOURCE_IP, badTotpRejection(), TRACE_ID);

        assertEquals(DECISION_REJECTED_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void decisionRejected_BadTotp_IsDenied() throws Exception {
        auditLog.decisionRejected(TestAuditEntries.SOURCE_IP, badTotpRejection(), TRACE_ID);

        assertEquals(AuditResult.DENIED.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void orderTampered_HashMismatch_UsesOrderTamperedAction() throws Exception {
        auditLog.orderTampered(TestAuditEntries.SOURCE_IP, hashTampering(), TRACE_ID);

        assertEquals(AuditAction.ORDER_TAMPERED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void orderTampered_HashMismatch_IsFailure() throws Exception {
        auditLog.orderTampered(TestAuditEntries.SOURCE_IP, hashTampering(), TRACE_ID);

        assertEquals(AuditResult.FAILURE.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void orderTampered_HashMismatch_RecordsReasonFolioAndTrace() throws Exception {
        auditLog.orderTampered(TestAuditEntries.SOURCE_IP, hashTampering(), TRACE_ID);

        assertEquals(ORDER_TAMPERED_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void orderTampered_HashMismatch_RecordsViewer() throws Exception {
        auditLog.orderTampered(TestAuditEntries.SOURCE_IP, hashTampering(), TRACE_ID);

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
    }

    @Test
    public void orderRejected_InvalidSignature_UsesOrderRejectedAction() throws Exception {
        auditLog.orderRejected(TestAuditEntries.SOURCE_IP, signatureRejection(), TRACE_ID);

        assertEquals(AuditAction.ORDER_REJECTED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void orderRejected_InvalidSignature_IsDenied() throws Exception {
        auditLog.orderRejected(TestAuditEntries.SOURCE_IP, signatureRejection(), TRACE_ID);

        assertEquals(AuditResult.DENIED.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void orderRejected_InvalidSignature_RecordsReasonFolioAndTrace() throws Exception {
        auditLog.orderRejected(TestAuditEntries.SOURCE_IP, signatureRejection(), TRACE_ID);

        assertEquals(ORDER_REJECTED_DETAIL, appender.onlyEntry().getDetail());
    }

    @Test
    public void orderRejected_InvalidSignature_RecordsUser() throws Exception {
        auditLog.orderRejected(TestAuditEntries.SOURCE_IP, signatureRejection(), TRACE_ID);

        assertEquals(Optional.of(USER), appender.onlyEntry().getUser());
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

    private Optional<OrderRefusedException> attemptOrder(RecordingOrderWrite write) throws AuditFailureException {
        Optional<OrderRefusedException> refusal = Optional.empty();
        try {
            auditLog.storeOrder(TestAuditEntries.SOURCE_IP, session, write);
        } catch (OrderRefusedException e) {
            refusal = Optional.of(e);
        }

        return refusal;
    }

    private static RecordingOrderWrite acceptedWrite() {
        return new RecordingOrderWrite(Folio.of(FOLIO), Optional.empty());
    }

    private static RecordingOrderWrite refusedWrite() {
        return new RecordingOrderWrite(Folio.of(FOLIO), Optional.of(OrderRefusal.INVALID_SIGNATURE));
    }

    private static TamperingReport hashTampering() {
        return new TamperingReport(Username.of(USER), FOLIO, OrderTampering.DOCUMENT_HASH_MISMATCH);
    }

    private static OrderRejection signatureRejection() {
        return new OrderRejection(Username.of(USER), Folio.of(FOLIO), OrderRefusal.INVALID_SIGNATURE);
    }

    private static RecordingDecisionWrite decisionWrite(Decision decision) {
        return new RecordingDecisionWrite(Folio.of(FOLIO), decision, Optional.empty());
    }

    private static DecisionRejection badTotpRejection() {
        return new DecisionRejection(Username.of(USER), Folio.of(FOLIO), BAD_TOTP_REASON);
    }

    private void attemptDecision(RecordingDecisionWrite write) {
        assertThrows(OrderRefusedException.class,
                () -> auditLog.recordDecision(TestAuditEntries.SOURCE_IP, session, write));
    }
}
