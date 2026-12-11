package mx.uv.fei.securevault.core.protocol;


public final class AuditServices {

    private final AuditTrail trail;
    private final AuditViewer viewer;
    private final IntegrityChecker checker;

    public AuditServices(AuditTrail trail, AuditViewer viewer, IntegrityChecker checker) {
        this.trail = trail;
        this.viewer = viewer;
        this.checker = checker;
    }

    public AuditTrail getTrail() {
        return trail;
    }

    public AuditViewer getViewer() {
        return viewer;
    }

    public IntegrityChecker getChecker() {
        return checker;
    }
}
