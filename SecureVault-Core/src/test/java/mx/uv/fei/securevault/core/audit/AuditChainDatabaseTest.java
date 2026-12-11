package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Path;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;
import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class AuditChainDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String ANCHOR_FILE = "security-log.anchor";
    private static final String SKIP_MESSAGE = "Sin SV_DB_PASSWORD o SV_LOG_KEY: se omite la prueba con MySQL";
    private static final String UNUSED_KEYSTORE_PASSWORD = "not-used-in-database-tests";
    private static final String NON_UTC_ZONE = "America/Mexico_City";
    private static final String UTC_ZONE = "UTC";
    private static final String TRACE_ID = "0A1B2C3D";
    private static final int APPENDED_ENTRIES = 3;

    @TempDir
    Path folder;

    private final TimeZone originalZone = TimeZone.getDefault();
    private AppConfig config;
    private AuditLogRepository repository;
    private AuditAnchor anchor;
    private AuditChain chain;

    @BeforeEach
    public void connect() throws Exception {
        assumeTrue(hasVariable(AppConfigLoader.DB_PASSWORD_VARIABLE)
                && hasVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, AuditChainDatabaseTest::readTestEnvironment);
        repository = new AuditLogRepository(new DatabaseConnectionFactory(config));
        anchor = new AuditAnchor(folder.resolve(ANCHOR_FILE));
        chain = new AuditChain(repository, new AuditEntryHasher(config.getSecurityLogKey()), anchor);
    }

    @AfterEach
    public void restore() {
        TimeZone.setDefault(originalZone);
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void append_ThreeEntries_KeepsChainIntact() throws Exception {
        for (int index = 0; index < APPENDED_ENTRIES; index++) {
            chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL + index));
        }
        AuditChainVerifier verifier = new AuditChainVerifier(new AuditEntryHasher(config.getSecurityLogKey()));

        AuditVerification verification = verifier.verify(repository.findAll(), anchor.readLatestHash());

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void append_AnyEntry_StoresHashAsLatest() throws Exception {
        String hash = chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));

        Optional<String> latestHash = repository.findLatestHash();

        assertEquals(Optional.of(hash), latestHash);
    }

    @Test
    public void findAll_ReadInOtherDefaultZone_ReadsSameInstant() throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone(UTC_ZONE));
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));
        TimeZone.setDefault(TimeZone.getTimeZone(NON_UTC_ZONE));

        List<AuditLogRecord> records = repository.findAll();

        assertEquals(TestAuditEntries.TIMESTAMP, records.get(records.size() - 1).getEntry().getTimestamp());
    }

    @Test
    public void requestRejected_AnyRequest_AppendsRejectedAction() throws Exception {
        AuditLog auditLog = new AuditLog(chain, Clock.fixed(TestAuditEntries.TIMESTAMP, ZoneOffset.UTC));
        auditLog.requestRejected(TestAuditEntries.SOURCE_IP, ErrorCategory.INTEGRITY, TRACE_ID);

        List<AuditLogRecord> records = repository.findAll();

        assertEquals(AuditAction.REQUEST_REJECTED.getDatabaseValue(),
                records.get(records.size() - 1).getEntry().getAction());
    }

    private static boolean hasVariable(String variable) {
        String value = System.getenv(variable);

        return value != null && !value.isEmpty();
    }

    private static String readTestEnvironment(String variable) {
        String value = System.getenv(variable);
        if (value == null && AppConfigLoader.KEYSTORE_PASSWORD_VARIABLE.equals(variable)) {
            value = UNUSED_KEYSTORE_PASSWORD;
        }
        if (value == null && AppConfigLoader.PROXY_KEY_VARIABLE.equals(variable)) {
            value = TestProxySigner.ENCODED_KEY;
        }

        return value;
    }
}
