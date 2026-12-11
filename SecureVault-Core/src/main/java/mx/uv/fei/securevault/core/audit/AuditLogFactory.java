package mx.uv.fei.securevault.core.audit;


import java.nio.file.Paths;
import java.time.Clock;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.protocol.AuditServices;


public final class AuditLogFactory {

    private AuditLogFactory() {
    }

    public static AuditChainInspector createInspector(AppConfig config) {
        return new AuditChainInspector(repositoryFor(config),
                new AuditChainVerifier(new AuditEntryHasher(config.getSecurityLogKey())), anchorFor(config));
    }

    public static AuditServices createServices(AppConfig config, Clock clock) {
        AuditLogRepository repository = repositoryFor(config);
        AuditChain chain = new AuditChain(repository, new AuditEntryHasher(config.getSecurityLogKey()),
                anchorFor(config));
        AuditLog auditLog = new AuditLog(chain, clock);
        ChainInspection inspection = new LockedChainInspection(chain, createInspector(config));

        return new AuditServices(auditLog, new AuditLogViewer(repository),
                new AuditChainChecker(inspection, auditLog));
    }

    private static AuditLogRepository repositoryFor(AppConfig config) {
        return new AuditLogRepository(new DatabaseConnectionFactory(config));
    }

    private static AuditAnchor anchorFor(AppConfig config) {
        return new AuditAnchor(Paths.get(config.getSecurityLogAnchorPath()));
    }
}
