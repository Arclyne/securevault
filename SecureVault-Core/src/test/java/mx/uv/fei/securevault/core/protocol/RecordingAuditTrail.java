package mx.uv.fei.securevault.core.protocol;


import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class RecordingAuditTrail implements AuditTrail {

    private final List<ErrorCategory> categories = Collections.synchronizedList(new ArrayList<>());
    private final List<String> sourceIps = Collections.synchronizedList(new ArrayList<>());
    private final List<Username> successfulLogins = Collections.synchronizedList(new ArrayList<>());
    private final List<LoginFailure> failedLogins = Collections.synchronizedList(new ArrayList<>());
    private final List<SessionRejection> sessionRejections = Collections.synchronizedList(new ArrayList<>());
    private final List<PermissionDenial> permissionDenials = Collections.synchronizedList(new ArrayList<>());
    private final List<SessionClaims> logouts = Collections.synchronizedList(new ArrayList<>());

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
