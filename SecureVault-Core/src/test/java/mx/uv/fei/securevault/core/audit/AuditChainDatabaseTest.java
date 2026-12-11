package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;
import java.util.stream.Collectors;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;
import mx.uv.fei.securevault.core.protocol.LoginFailure;
import mx.uv.fei.securevault.core.protocol.LoginFailureReason;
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
    private static final String AUDITOR = "auditor01";
    private static final String FOREIGN_HASH = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    private static final String EMPTY_ANCHOR = "";
    private static final String TAMPERED_TABLE_MESSAGE = "La tabla bitacora ya trae filas alteradas: se omite";
    private static final String ACCENTED_CHARACTER = "á";
    private static final long NO_PREVIOUS_ID = 0L;
    private static final int APPENDED_ENTRIES = 3;

    @TempDir
    Path folder;

    private final TimeZone originalZone = TimeZone.getDefault();
    private AppConfig config;
    private AuditLogRepository repository;
    private AuditAnchor anchor;
    private AuditChain chain;
    private AuditChainVerifier verifier;
    private String startHash;
    private long startId;

    @BeforeEach
    public void connect() throws Exception {
        assumeTrue(hasVariable(AppConfigLoader.DB_PASSWORD_VARIABLE)
                && hasVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, AuditChainDatabaseTest::readTestEnvironment);
        repository = new AuditLogRepository(new DatabaseConnectionFactory(config));
        AuditEntryHasher hasher = new AuditEntryHasher(config.getSecurityLogKey());
        anchor = new AuditAnchor(folder.resolve(ANCHOR_FILE));
        chain = new AuditChain(repository, hasher, anchor);
        verifier = new AuditChainVerifier(hasher);
        Optional<AuditLogRecord> latestRecord = repository.findLatestRecord();
        startHash = latestRecord.map(AuditLogRecord::getCurrentHash).orElse(AuditEntryHasher.GENESIS_HASH);
        startId = latestRecord.map(AuditLogRecord::getId).orElse(NO_PREVIOUS_ID);
        if (latestRecord.isPresent()) {
            anchor.saveLatestHash(startHash);
        }
    }

    @AfterEach
    public void restore() {
        TimeZone.setDefault(originalZone);
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void append_ThreeEntries_KeepsOwnEntriesIntact() throws Exception {
        for (int index = 0; index < APPENDED_ENTRIES; index++) {
            chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL + index));
        }

        AuditVerification verification = verifier.verifyFrom(startHash, ownRecords(), anchor.readLatestHash());

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void append_AnyEntry_StoresHashAsLatest() throws Exception {
        String hash = chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));

        Optional<String> latestHash = repository.findLatestRecord().map(AuditLogRecord::getCurrentHash);

        assertEquals(Optional.of(hash), latestHash);
    }

    @Test
    public void append_AccentedDetailOverLimit_KeepsOwnEntriesIntact() throws Exception {
        chain.append(TestAuditEntries.entryWithDetail(repeat(ACCENTED_CHARACTER,
                AuditLogEntry.MAX_DETAIL_LENGTH + 1)));

        AuditVerification verification = verifier.verifyFrom(startHash, ownRecords(), anchor.readLatestHash());

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void append_AnchorOneEntryBehind_AppendsEntry() throws Exception {
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));
        anchor.saveLatestHash(startHash);
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);

        assertDoesNotThrow(() -> chain.append(entry));
    }

    @Test
    public void append_AnchorNotInChain_ThrowsIllegalStateException() throws Exception {
        anchor.saveLatestHash(FOREIGN_HASH);
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);

        assertThrows(IllegalStateException.class, () -> chain.append(entry));
    }

    @Test
    public void append_EmptyAnchorFile_ThrowsIllegalStateException() throws Exception {
        anchor.saveLatestHash(EMPTY_ANCHOR);
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);

        assertThrows(IllegalStateException.class, () -> chain.append(entry));
    }

    @Test
    public void append_AnchorDeletedWithEntries_ThrowsIllegalStateException() throws Exception {
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));
        Files.delete(folder.resolve(ANCHOR_FILE));
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);

        assertThrows(IllegalStateException.class, () -> chain.append(entry));
    }

    @Test
    public void findLatestRecord_EntryWithoutUser_ReadsEmptyUser() throws Exception {
        chain.append(new AuditLogEntry(TestAuditEntries.TIMESTAMP, Optional.empty(), TestAuditEntries.SOURCE_IP,
                AuditAction.REQUEST_REJECTED, AuditResult.DENIED, TestAuditEntries.DETAIL));

        Optional<String> user = repository.findLatestRecord().flatMap(record -> record.getEntry().getUser());

        assertEquals(Optional.empty(), user);
    }

    @Test
    public void findLatestRecord_ReadInOtherDefaultZone_ReadsSameInstant() throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone(UTC_ZONE));
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));
        TimeZone.setDefault(TimeZone.getTimeZone(NON_UTC_ZONE));

        Optional<Instant> timestamp = repository.findLatestRecord().map(record -> record.getEntry().getTimestamp());

        assertEquals(Optional.of(TestAuditEntries.TIMESTAMP), timestamp);
    }

    @Test
    public void requestRejected_AnyRequest_AppendsRejectedAction() throws Exception {
        auditLog().requestRejected(TestAuditEntries.SOURCE_IP, ErrorCategory.INTEGRITY, TRACE_ID);

        Optional<String> action = repository.findLatestRecord().map(record -> record.getEntry().getAction());

        assertEquals(Optional.of(AuditAction.REQUEST_REJECTED.getDatabaseValue()), action);
    }

    @Test
    public void auditChainVerified_AlteredChain_RecordsFailure() throws Exception {
        auditLog().auditChainVerified(AUDITOR, TestAuditEntries.SOURCE_IP, AuditVerification.alteredAt(startId));

        Optional<String> result = repository.findLatestRecord().map(record -> record.getEntry().getResult());

        assertEquals(Optional.of(AuditResult.FAILURE.getDatabaseValue()), result);
    }

    @Test
    public void requestRejected_AnchorNotInChain_ThrowsAuditFailureException() throws Exception {
        anchor.saveLatestHash(FOREIGN_HASH);
        AuditLog auditLog = auditLog();

        assertThrows(AuditFailureException.class,
                () -> auditLog.requestRejected(TestAuditEntries.SOURCE_IP, ErrorCategory.INTEGRITY, TRACE_ID));
    }

    @Test
    public void inspect_AnchorAtLatestEntry_ReturnsIntact() throws Exception {
        assumeTrue(existingChainIsIntact(), TAMPERED_TABLE_MESSAGE);
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));

        AuditVerification verification = inspector().inspect();

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void inspect_AnchorNotInChain_ReturnsEntriesMissingAtEnd() throws Exception {
        assumeTrue(existingChainIsIntact(), TAMPERED_TABLE_MESSAGE);
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));
        anchor.saveLatestHash(FOREIGN_HASH);

        AuditVerification verification = inspector().inspect();

        assertEquals(AuditChainStatus.ENTRIES_MISSING_AT_END, verification.getStatus());
    }

    private AuditChainInspector inspector() {
        return new AuditChainInspector(repository, verifier, anchor);
    }

    private boolean existingChainIsIntact() throws Exception {
        List<AuditLogRecord> existing = repository.findAll().stream().filter(record -> record.getId() <= startId)
                .collect(Collectors.toList());

        return !verifier.verify(existing, Optional.of(startHash)).getBrokenEntryId().isPresent();
    }

    @Test
    public void loginFailed_LockingFailure_AppendsAccountLockedAction() throws Exception {
        auditLog().loginFailed(TestAuditEntries.SOURCE_IP,
                new LoginFailure(LoginFailureReason.ACCOUNT_LOCKED, Optional.of(Username.of(TestAuditEntries.USER))),
                TRACE_ID);

        Optional<String> action = repository.findLatestRecord().map(record -> record.getEntry().getAction());

        assertEquals(Optional.of(AuditAction.ACCOUNT_LOCKED.getDatabaseValue()), action);
    }

    @Test
    public void loginFailed_UnknownUser_StoresNoUser() throws Exception {
        auditLog().loginFailed(TestAuditEntries.SOURCE_IP,
                new LoginFailure(LoginFailureReason.UNKNOWN_USER, Optional.empty()), TRACE_ID);

        Optional<String> user = repository.findLatestRecord().flatMap(record -> record.getEntry().getUser());

        assertEquals(Optional.empty(), user);
    }

    @Test
    public void loginSucceeded_KnownUser_AppendsLoginAction() throws Exception {
        auditLog().loginSucceeded(TestAuditEntries.SOURCE_IP, Username.of(TestAuditEntries.USER));

        Optional<String> action = repository.findLatestRecord().map(record -> record.getEntry().getAction());

        assertEquals(Optional.of(AuditAction.LOGIN_SUCCEEDED.getDatabaseValue()), action);
    }

    private AuditLog auditLog() {
        return new AuditLog(chain, Clock.fixed(TestAuditEntries.TIMESTAMP, ZoneOffset.UTC));
    }

    private List<AuditLogRecord> ownRecords() throws Exception {
        return repository.findAll().stream().filter(record -> record.getId() > startId).collect(Collectors.toList());
    }

    private String repeat(String unit, int times) {
        StringBuilder text = new StringBuilder();
        for (int index = 0; index < times; index++) {
            text.append(unit);
        }

        return text.toString();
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
