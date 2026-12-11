package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.DecisionWrite;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderWrite;
import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.AuditTrail;
import mx.uv.fei.securevault.core.protocol.DecisionRejection;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;
import mx.uv.fei.securevault.core.protocol.LoginFailure;
import mx.uv.fei.securevault.core.protocol.LoginFailureReason;
import mx.uv.fei.securevault.core.protocol.OrderRejection;
import mx.uv.fei.securevault.core.protocol.PermissionDenial;
import mx.uv.fei.securevault.core.protocol.SessionRejection;
import mx.uv.fei.securevault.core.protocol.TamperingReport;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionFailure;


public final class AuditLog implements AuditTrail {

    static final String APPEND_FAILED_MESSAGE = "Could not append to the audit log";
    private static final String CATEGORY_LABEL = "category=";
    private static final String TRACE_ID_LABEL = " traceId=";
    private static final String STATUS_LABEL = "status=";
    private static final String REASON_LABEL = "reason=";
    private static final String LIMIT_LABEL = "limit=";
    private static final String SUCCESS_DETAIL = "reason=NONE";
    private static final String ACTION_LABEL = "action=";
    private static final String FIELD_SEPARATOR = " ";
    private static final String TOKEN_ID_LABEL = " jti=";
    private static final String NO_TOKEN_ID = "";
    private static final String FOLIO_LABEL = "folio=";
    private static final String ORDER_NOT_STORED_MESSAGE = "Could not store the order with its audit entry";
    private static final String DECISION_NOT_STORED_MESSAGE = "Could not store the decision with its audit entry";
    private static final String DECIDED_AT_LABEL = " decidedAt=";

    private final AuditEntryAppender chain;
    private final Clock clock;

    public AuditLog(AuditEntryAppender chain, Clock clock) {
        this.chain = chain;
        this.clock = clock;
    }

    @Override
    public void requestRejected(String sourceIp, ErrorCategory category, String traceId)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.empty(), sourceIp, AuditAction.REQUEST_REJECTED,
                AuditResult.DENIED, CATEGORY_LABEL + category + TRACE_ID_LABEL + traceId));
    }

    @Override
    public void loginSucceeded(String sourceIp, Username username) throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(username.getValue()), sourceIp,
                AuditAction.LOGIN_SUCCEEDED, AuditResult.SUCCESS, SUCCESS_DETAIL));
    }

    @Override
    public void loginFailed(String sourceIp, LoginFailure failure, String traceId) throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), failure.getKnownUsername().map(Username::getValue), sourceIp,
                actionFor(failure.getReason()), AuditResult.DENIED,
                REASON_LABEL + failure.getReason() + TRACE_ID_LABEL + traceId));
    }

    @Override
    public void sessionRejected(String sourceIp, SessionRejection rejection, String traceId)
            throws AuditFailureException {
        SessionFailure failure = rejection.getFailure();
        append(new AuditLogEntry(clock.instant(), failure.getKnownUsername().map(Username::getValue), sourceIp,
                AuditAction.SESSION_REJECTED, AuditResult.DENIED,
                REASON_LABEL + failure.getProblem() + FIELD_SEPARATOR + ACTION_LABEL
                        + rejection.getAction().getProtocolValue()
                        + failure.getKnownTokenId().map(TOKEN_ID_LABEL::concat).orElse(NO_TOKEN_ID)
                        + TRACE_ID_LABEL + traceId));
    }

    @Override
    public void permissionDenied(String sourceIp, PermissionDenial denial, String traceId)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(denial.getUsername().getValue()), sourceIp,
                AuditAction.PERMISSION_DENIED, AuditResult.DENIED,
                ACTION_LABEL + denial.getAction().getProtocolValue() + TRACE_ID_LABEL + traceId));
    }

    @Override
    public void logoutSucceeded(String sourceIp, SessionClaims session) throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(session.getUsername().getValue()), sourceIp,
                AuditAction.LOGOUT_SUCCEEDED, AuditResult.SUCCESS,
                SUCCESS_DETAIL + TOKEN_ID_LABEL + session.getTokenId()));
    }

    @Override
    public void storeOrder(String sourceIp, SessionClaims session, OrderWrite write)
            throws AuditFailureException, OrderRefusedException {
        AuditLogEntry entry = new AuditLogEntry(clock.instant(), Optional.of(session.getUsername().getValue()),
                sourceIp, AuditAction.ORDER_CREATED, AuditResult.SUCCESS, FOLIO_LABEL + write.getFolio().getValue());
        try {
            chain.appendAfter(connection -> {
                write.writeTo(connection);

                return entry;
            });
        } catch (SQLException | IOException | GeneralSecurityException | IllegalStateException e) {
            throw new AuditFailureException(ORDER_NOT_STORED_MESSAGE, e);
        }
    }

    @Override
    public void orderRejected(String sourceIp, OrderRejection rejection, String traceId)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(rejection.getUsername().getValue()), sourceIp,
                AuditAction.ORDER_REJECTED, AuditResult.DENIED,
                REASON_LABEL + rejection.getReason() + FIELD_SEPARATOR + FOLIO_LABEL + rejection.getFolio().getValue()
                        + TRACE_ID_LABEL + traceId));
    }

    @Override
    public void recordDecision(String sourceIp, SessionClaims session, DecisionWrite write)
            throws AuditFailureException, OrderRefusedException {
        AuditLogEntry entry = new AuditLogEntry(clock.instant(), Optional.of(session.getUsername().getValue()),
                sourceIp, actionFor(write.getDecision()), AuditResult.SUCCESS,
                FOLIO_LABEL + write.getFolio().getValue() + DECIDED_AT_LABEL + write.getDecidedAt().getValue());
        try {
            chain.appendAfter(connection -> {
                write.writeTo(connection);

                return entry;
            });
        } catch (SQLException | IOException | GeneralSecurityException | IllegalStateException e) {
            throw new AuditFailureException(DECISION_NOT_STORED_MESSAGE, e);
        }
    }

    @Override
    public void decisionRejected(String sourceIp, DecisionRejection rejection, String traceId)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(rejection.getAuthorizer().getValue()), sourceIp,
                AuditAction.DECISION_REJECTED, AuditResult.DENIED,
                REASON_LABEL + rejection.getReason() + FIELD_SEPARATOR + FOLIO_LABEL
                        + rejection.getFolio().getValue() + TRACE_ID_LABEL + traceId));
    }

    @Override
    public void auditLogViewed(String sourceIp, SessionClaims session, int limit) throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(session.getUsername().getValue()), sourceIp,
                AuditAction.AUDIT_LOG_VIEWED, AuditResult.SUCCESS, LIMIT_LABEL + limit));
    }

    @Override
    public void orderTampered(String sourceIp, TamperingReport report, String traceId)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(report.getViewer().getValue()), sourceIp,
                AuditAction.ORDER_TAMPERED, AuditResult.FAILURE,
                REASON_LABEL + report.getTampering() + FIELD_SEPARATOR + FOLIO_LABEL + report.getFolio()
                        + TRACE_ID_LABEL + traceId));
    }

    public void auditChainVerified(String auditor, String sourceIp, AuditVerification verification)
            throws AuditFailureException {
        append(new AuditLogEntry(clock.instant(), Optional.of(auditor), sourceIp,
                AuditAction.AUDIT_CHAIN_VERIFIED, resultOf(verification), STATUS_LABEL + verification.getStatus()));
    }

    private void append(AuditLogEntry entry) throws AuditFailureException {
        try {
            chain.append(entry);
        } catch (SQLException | IOException | GeneralSecurityException | IllegalStateException e) {
            throw new AuditFailureException(APPEND_FAILED_MESSAGE, e);
        }
    }

    private AuditAction actionFor(LoginFailureReason reason) {
        AuditAction action = AuditAction.LOGIN_FAILED;
        if (reason == LoginFailureReason.ACCOUNT_LOCKED) {
            action = AuditAction.ACCOUNT_LOCKED;
        }

        return action;
    }

    private AuditAction actionFor(Decision decision) {
        AuditAction action = AuditAction.ORDER_DECLINED;
        if (decision == Decision.APPROVE) {
            action = AuditAction.ORDER_APPROVED;
        }

        return action;
    }

    private AuditResult resultOf(AuditVerification verification) {
        AuditResult result = AuditResult.FAILURE;
        if (verification.getStatus() == AuditChainStatus.INTACT) {
            result = AuditResult.SUCCESS;
        }

        return result;
    }
}
