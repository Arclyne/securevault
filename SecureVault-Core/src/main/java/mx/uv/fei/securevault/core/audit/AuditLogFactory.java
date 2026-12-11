package mx.uv.fei.securevault.core.audit;


import java.nio.file.Paths;
import java.time.Clock;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;


public final class AuditLogFactory {

    private AuditLogFactory() {
    }

    public static AuditChainInspector createInspector(AppConfig config) {
        return new AuditChainInspector(repositoryFor(config),
                new AuditChainVerifier(new AuditEntryHasher(config.getSecurityLogKey())), anchorFor(config));
    }

    public static AuditLog createLog(AppConfig config, Clock clock) {
        AuditChain chain = new AuditChain(repositoryFor(config), new AuditEntryHasher(config.getSecurityLogKey()),
                anchorFor(config));

        return new AuditLog(chain, clock);
    }

    public static AuditChainChecker createChainChecker(AppConfig config, AuditLog auditLog) {
        return new AuditChainChecker(createInspector(config), auditLog);
    }

    public static AuditLogViewer createViewer(AppConfig config) {
        return new AuditLogViewer(repositoryFor(config));
    }

    private static AuditLogRepository repositoryFor(AppConfig config) {
        return new AuditLogRepository(new DatabaseConnectionFactory(config));
    }

    private static AuditAnchor anchorFor(AppConfig config) {
        return new AuditAnchor(Paths.get(config.getSecurityLogAnchorPath()));
    }
}
