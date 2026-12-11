package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.DecisionWrite;
import mx.uv.fei.securevault.core.order.OrderRefusal;
import mx.uv.fei.securevault.core.order.OrderRefusedException;
import mx.uv.fei.securevault.core.order.OrderWrite;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class RecordingAuditTrail implements AuditTrail {

    private final List<ErrorCategory> categories = Collections.synchronizedList(new ArrayList<>());
    private final List<String> sourceIps = Collections.synchronizedList(new ArrayList<>());
    private final List<Username> successfulLogins = Collections.synchronizedList(new ArrayList<>());
    private final List<LoginFailure> failedLogins = Collections.synchronizedList(new ArrayList<>());
    private final List<SessionRejection> sessionRejections = Collections.synchronizedList(new ArrayList<>());
    private final List<PermissionDenial> permissionDenials = Collections.synchronizedList(new ArrayList<>());
    private final List<SessionClaims> logouts = Collections.synchronizedList(new ArrayList<>());
    private final List<Folio> storedOrders = Collections.synchronizedList(new ArrayList<>());
    private final List<OrderTimestamp> storedCreatedAts = Collections.synchronizedList(new ArrayList<>());
    private final List<OrderRejection> orderRejections = Collections.synchronizedList(new ArrayList<>());
    private final List<TamperingReport> tamperings = Collections.synchronizedList(new ArrayList<>());
    private final List<Folio> decidedOrders = Collections.synchronizedList(new ArrayList<>());
    private final List<DecisionRejection> decisionRejections = Collections.synchronizedList(new ArrayList<>());
    private final List<Integer> viewLimits = Collections.synchronizedList(new ArrayList<>());
    private final List<SessionClaims> auditLogViewers = Collections.synchronizedList(new ArrayList<>());
    private Optional<OrderRefusal> refusal = Optional.empty();

    @Override
    public void requestRejected(String sourceIp, ErrorCategory category, String traceId) {
        categories.add(category);
        sourceIps.add(sourceIp);
    }

    @Override
    public void loginSucceeded(String sourceIp, Username username) {
        successfulLogins.add(username);
        sourceIps.add(sourceIp);
    }

    @Override
    public void loginFailed(String sourceIp, LoginFailure failure, String traceId) {
        failedLogins.add(failure);
        sourceIps.add(sourceIp);
    }

    @Override
    public void sessionRejected(String sourceIp, SessionRejection rejection, String traceId) {
        sessionRejections.add(rejection);
        sourceIps.add(sourceIp);
    }

    @Override
    public void permissionDenied(String sourceIp, PermissionDenial denial, String traceId) {
        permissionDenials.add(denial);
        sourceIps.add(sourceIp);
    }

    @Override
    public void logoutSucceeded(String sourceIp, SessionClaims session) {
        logouts.add(session);
        sourceIps.add(sourceIp);
    }

    @Override
    public void storeOrder(String sourceIp, SessionClaims session, OrderWrite write) throws OrderRefusedException {
        if (refusal.isPresent()) {
            throw new OrderRefusedException(refusal.get());
        }
        storedOrders.add(write.getFolio());
        storedCreatedAts.add(write.getCreatedAt());
        sourceIps.add(sourceIp);
    }

    @Override
    public void orderRejected(String sourceIp, OrderRejection rejection, String traceId) {
        orderRejections.add(rejection);
        sourceIps.add(sourceIp);
    }

    @Override
    public void recordDecision(String sourceIp, SessionClaims session, DecisionWrite write)
            throws OrderRefusedException {
        try {
            write.writeTo(null);
        } catch (SQLException | GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        decidedOrders.add(write.getFolio());
        sourceIps.add(sourceIp);
    }

    @Override
    public void decisionRejected(String sourceIp, DecisionRejection rejection, String traceId) {
        decisionRejections.add(rejection);
        sourceIps.add(sourceIp);
    }

    @Override
    public void orderTampered(String sourceIp, TamperingReport report, String traceId) {
        tamperings.add(report);
        sourceIps.add(sourceIp);
    }

    @Override
    public void auditLogViewed(String sourceIp, SessionClaims session, int limit) {
        auditLogViewers.add(session);
        viewLimits.add(limit);
        sourceIps.add(sourceIp);
    }

    public List<Integer> getViewLimits() {
        return new ArrayList<>(viewLimits);
    }

    public List<SessionClaims> getAuditLogViewers() {
        return new ArrayList<>(auditLogViewers);
    }

    public void refuseOrders(OrderRefusal reason) {
        refusal = Optional.of(reason);
    }

    public List<Folio> getDecidedOrders() {
        return new ArrayList<>(decidedOrders);
    }

    public List<DecisionRejection> getDecisionRejections() {
        return new ArrayList<>(decisionRejections);
    }

    public List<Folio> getStoredOrders() {
        return new ArrayList<>(storedOrders);
    }

    public List<OrderTimestamp> getStoredCreatedAts() {
        return new ArrayList<>(storedCreatedAts);
    }

    public List<TamperingReport> getTamperings() {
        return new ArrayList<>(tamperings);
    }

    public List<OrderRejection> getOrderRejections() {
        return new ArrayList<>(orderRejections);
    }

    public List<SessionRejection> getSessionRejections() {
        return new ArrayList<>(sessionRejections);
    }

    public List<PermissionDenial> getPermissionDenials() {
        return new ArrayList<>(permissionDenials);
    }

    public List<SessionClaims> getLogouts() {
        return new ArrayList<>(logouts);
    }

    public List<ErrorCategory> getCategories() {
        return new ArrayList<>(categories);
    }

    public List<String> getSourceIps() {
        return new ArrayList<>(sourceIps);
    }

    public List<Username> getSuccessfulLogins() {
        return new ArrayList<>(successfulLogins);
    }

    public List<LoginFailure> getFailedLogins() {
        return new ArrayList<>(failedLogins);
    }
}
