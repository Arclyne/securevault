package mx.uv.fei.securevault.core.protocol;


import java.util.ArrayList;
import java.util.Collections;
import java.util.List;


public final class RecordingAuditTrail implements AuditTrail {

    private final List<ErrorCategory> categories = Collections.synchronizedList(new ArrayList<>());
    private final List<String> sourceIps = Collections.synchronizedList(new ArrayList<>());

    @Override
    public void requestRejected(String sourceIp, ErrorCategory category, String traceId) {
        categories.add(category);
        sourceIps.add(sourceIp);
    }

    public List<ErrorCategory> getCategories() {
        return new ArrayList<>(categories);
    }

    public List<String> getSourceIps() {
        return new ArrayList<>(sourceIps);
    }
}
