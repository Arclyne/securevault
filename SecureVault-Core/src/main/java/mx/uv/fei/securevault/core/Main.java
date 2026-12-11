package mx.uv.fei.securevault.core;


import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;

import mx.uv.fei.securevault.core.audit.AuditChainStatus;
import mx.uv.fei.securevault.core.audit.AuditLog;
import mx.uv.fei.securevault.core.audit.AuditLogFactory;
import mx.uv.fei.securevault.core.audit.AuditVerification;
import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.ConfigException;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.network.CoreServer;
import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.AuditServices;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class Main {

    private static final Logger log = LoggerFactory.getLogger(Main.class);
    private static final String DEFAULT_CONFIG_FILE = "config.properties";
    private static final int EXIT_INVALID_CONFIG = 1;
    private static final int EXIT_DATABASE_UNAVAILABLE = 2;
    private static final int EXIT_TLS_UNAVAILABLE = 3;
    private static final int EXIT_AUDIT_UNAVAILABLE = 4;
    private static final String INVALID_CONFIG_LOG = "Invalid configuration: {}";
    private static final String DATABASE_UNAVAILABLE_LOG = "Could not connect to MySQL (SQLState {}): {}";
    private static final String TLS_UNAVAILABLE_LOG = "Could not start TLS: {}";
    private static final String DATABASE_READY_LOG = "MySQL connection OK";
    private static final String AUDIT_UNAVAILABLE_LOG = "Could not verify the audit log: {}";
    private static final String AUDIT_CONSISTENT_LOG = "Audit log verified: {}";
    private static final String AUDIT_ANCHOR_BEHIND_LOG =
            "Audit anchor is behind the latest entry; rejections will fail if it is more than one entry behind";
    private static final String AUDIT_TAMPERED_LOG = "Audit log is NOT consistent: {} (first altered entry: {})";
    private static final String NO_ALTERED_ENTRY = "none";

    private Main() {
    }

    public static void main(String[] args) {
        String configPath = args.length > 0 ? args[0] : DEFAULT_CONFIG_FILE;
        try {
            AppConfig config = AppConfigLoader.load(configPath);
            startServer(config);
        } catch (ConfigException e) {
            log.error(INVALID_CONFIG_LOG, e.getMessage());
            System.exit(EXIT_INVALID_CONFIG);
        } catch (SQLException e) {
            log.error(DATABASE_UNAVAILABLE_LOG, e.getSQLState(), e.getMessage());
            System.exit(EXIT_DATABASE_UNAVAILABLE);
        } catch (AuditFailureException e) {
            log.error(AUDIT_UNAVAILABLE_LOG, String.valueOf(e.getCause()));
            System.exit(EXIT_AUDIT_UNAVAILABLE);
        } catch (IOException | GeneralSecurityException e) {
            log.error(TLS_UNAVAILABLE_LOG, e.getMessage());
            System.exit(EXIT_TLS_UNAVAILABLE);
        }
    }

    private static void checkDatabase(AppConfig config) throws SQLException {
        try (Connection connection = new DatabaseConnectionFactory(config).open()) {
            log.info(DATABASE_READY_LOG);
        }
    }

    private static AuditLog prepareAuditLog(AppConfig config) throws AuditFailureException {
        reportAuditChain(AuditLogFactory.createInspector(config).inspect());

        return AuditLogFactory.createLog(config, Clock.systemUTC());
    }

    private static AuditServices auditServicesFor(AppConfig config) throws AuditFailureException {
        AuditLog auditLog = prepareAuditLog(config);

        return new AuditServices(auditLog, AuditLogFactory.createViewer(config),
                AuditLogFactory.createChainChecker(config, auditLog));
    }

    private static void reportAuditChain(AuditVerification verification) {
        if (!verification.isConsistent()) {
            log.error(AUDIT_TAMPERED_LOG, verification.getStatus(),
                    verification.getBrokenEntryId().map(String::valueOf).orElse(NO_ALTERED_ENTRY));
        } else if (verification.getStatus() == AuditChainStatus.ANCHOR_BEHIND) {
            log.warn(AUDIT_ANCHOR_BEHIND_LOG);
        } else {
            log.info(AUDIT_CONSISTENT_LOG, verification.getStatus());
        }
    }

    private static void startServer(AppConfig config)
            throws SQLException, AuditFailureException, IOException, GeneralSecurityException {
        CoreServer server;
        try {
            checkDatabase(config);
            server = CoreServer.open(config, auditServicesFor(config));
        } finally {
            config.getKeystorePassword().wipe();
        }
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
        server.serve();
    }
}
