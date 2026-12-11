package mx.uv.fei.securevault.core.protocol;


public final class AuditServices {

    private final AuditTrail trail;
    private final AuditViewer viewer;

    public AuditServices(AuditTrail trail, AuditViewer viewer) {
        this.trail = trail;
        this.viewer = viewer;
    }

    public AuditTrail getTrail() {
        return trail;
    }

    public AuditViewer getViewer() {
        return viewer;
    }
}
