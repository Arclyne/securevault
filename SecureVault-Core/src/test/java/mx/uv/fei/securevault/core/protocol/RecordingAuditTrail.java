package mx.uv.fei.securevault.core.protocol;


import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import mx.uv.fei.securevault.core.domain.Username;


public final class RecordingAuditTrail implements AuditTrail {

    private final List<ErrorCategory> categories = Collections.synchronizedList(new ArrayList<>());
    private final List<String> sourceIps = Collections.synchronizedList(new ArrayList<>());
    private final List<Username> successfulLogins = Collections.synchronizedList(new ArrayList<>());
    private final List<LoginFailure> failedLogins = Collections.synchronizedList(new ArrayList<>());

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
