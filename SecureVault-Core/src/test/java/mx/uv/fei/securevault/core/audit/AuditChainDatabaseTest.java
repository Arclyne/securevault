package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;
import java.util.UUID;
import java.util.stream.Collectors;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.AuditRow;
import mx.uv.fei.securevault.core.protocol.ChainReport;
import mx.uv.fei.securevault.core.protocol.ErrorCategory;
import mx.uv.fei.securevault.core.protocol.LoginFailure;
import mx.uv.fei.securevault.core.protocol.LoginFailureReason;
import mx.uv.fei.securevault.core.session.RevokedTokenRepository;
import mx.uv.fei.securevault.core.session.TestSessions;
import mx.uv.fei.securevault.core.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class AuditChainDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String ANCHOR_FILE = "security-log.anchor";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD or SV_LOG_KEY is not set: skipping the MySQL test";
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
    private static final int LATEST_LIMIT = 2;
    private static final int NEWEST = 0;
    private static final int SECOND_NEWEST = 1;
    private static final String SQL_REVOKE_TOKEN =
            "INSERT INTO tokens_revocados (jti, usuario_id, expira_en) VALUES (?, ?, ?)";
    private static final int TOKEN_ID_PARAMETER = 1;
    private static final int USER_ID_PARAMETER = 2;
    private static final int EXPIRES_AT_PARAMETER = 3;
    private static final String SEEDED_USER = "operador1";
    private static final String WORK_FAILED_MESSAGE = "The audited work failed";
    private static final String TEMPORARY_ANCHOR_FILE = "security-log.anchor.tmp";

    @TempDir
    Path folder;

    private final TimeZone originalZone = TimeZone.getDefault();
    private AppConfig config;
    private AuditLogRepository repository;
    private AuditAnchor anchor;
    private AuditChain chain;
    private AuditChainVerifier verifier;
    private DatabaseConnectionFactory connectionFactory;
    private String startHash;
    private long startId;

    @BeforeEach
    public void connect() throws Exception {
        assumeTrue(hasVariable(AppConfigLoader.DB_PASSWORD_VARIABLE)
                && hasVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
        repository = new AuditLogRepository(connectionFactory);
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
    public void findLatest_ThreeNewEntries_ReturnsOnlyTheLimit() throws Exception {
        appendOwnEntries();
        List<AuditLogRecord> latest = repository.findLatest(LATEST_LIMIT);

        assertEquals(LATEST_LIMIT, latest.size());
    }

    @Test
    public void findLatest_ThreeNewEntries_ReturnsNewestFirst() throws Exception {
        appendOwnEntries();
        List<AuditLogRecord> latest = repository.findLatest(LATEST_LIMIT);

        assertTrue(latest.get(NEWEST).getId() > latest.get(SECOND_NEWEST).getId());
    }

    @Test
    public void findLatest_ThreeNewEntries_StartsWithLatestRecord() throws Exception {
        appendOwnEntries();
        long latestId = repository.findLatestRecord().map(AuditLogRecord::getId).orElse(NO_PREVIOUS_ID);
        List<AuditLogRecord> latest = repository.findLatest(LATEST_LIMIT);

        assertEquals(latestId, latest.get(NEWEST).getId());
    }

    @Test
    public void latestRows_ThreeNewEntries_ReturnsLatestHash() throws Exception {
        appendOwnEntries();
        String latestHash = repository.findLatestRecord().map(AuditLogRecord::getCurrentHash).orElse(EMPTY_ANCHOR);
        List<AuditRow> rows = new AuditLogViewer(repository).latestRows(LATEST_LIMIT);

        assertEquals(latestHash, rows.get(NEWEST).getCurrentHash());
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
    public void verifyChain_IntactChain_ReportsConsistent() throws Exception {
        assumeTrue(existingChainIsIntact(), TAMPERED_TABLE_MESSAGE);
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));

        ChainReport report = chainChecker().verifyChain(TestSessions.auditorClaims(TestAuditEntries.TIMESTAMP),
                TestAuditEntries.SOURCE_IP);

        assertTrue(report.isConsistent());
    }

    @Test
    public void verifyChain_IntactChain_RecordsVerification() throws Exception {
        assumeTrue(existingChainIsIntact(), TAMPERED_TABLE_MESSAGE);
        chainChecker().verifyChain(TestSessions.auditorClaims(TestAuditEntries.TIMESTAMP),
                TestAuditEntries.SOURCE_IP);

        String latestAction = repository.findLatestRecord().map(record -> record.getEntry().getAction())
                .orElse(EMPTY_ANCHOR);

        assertEquals(AuditAction.AUDIT_CHAIN_VERIFIED.getDatabaseValue(), latestAction);
    }

    @Test
    public void inspect_AnchorNotInChain_ReturnsEntriesMissingAtEnd() throws Exception {
        assumeTrue(existingChainIsIntact(), TAMPERED_TABLE_MESSAGE);
        chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));
        anchor.saveLatestHash(FOREIGN_HASH);

        AuditVerification verification = inspector().inspect();

        assertEquals(AuditChainStatus.ENTRIES_MISSING_AT_END, verification.getStatus());
    }

    @Test
    public void appendAfter_CompletedWork_CommitsWork() throws Exception {
        String tokenId = UUID.randomUUID().toString();
        chain.appendAfter(connection -> revokeIn(connection, tokenId));

        assertTrue(revocations().isRevoked(tokenId));
    }

    @Test
    public void appendAfter_CompletedWork_KeepsOwnEntriesIntact() throws Exception {
        chain.appendAfter(connection -> revokeIn(connection, UUID.randomUUID().toString()));

        AuditVerification verification = verifier.verifyFrom(startHash, ownRecords(), anchor.readLatestHash());

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void appendAfter_CompletedWork_SavesAnchor() throws Exception {
        String hash = chain.appendAfter(connection -> revokeIn(connection, UUID.randomUUID().toString()));

        assertEquals(Optional.of(hash), anchor.readLatestHash());
    }

    @Test
    public void appendAfter_FailedWork_RollsBackWork() throws Exception {
        String tokenId = UUID.randomUUID().toString();
        attempt(connection -> {
            revokeIn(connection, tokenId);
            throw new SQLException(WORK_FAILED_MESSAGE);
        });

        assertFalse(revocations().isRevoked(tokenId));
    }

    @Test
    public void appendAfter_FailedWork_AppendsNothing() throws Exception {
        attempt(connection -> {
            revokeIn(connection, UUID.randomUUID().toString());
            throw new SQLException(WORK_FAILED_MESSAGE);
        });

        assertEquals(startHash, latestHash());
    }

    @Test
    public void appendAfter_AnchorNotInChain_RollsBackWork() throws Exception {
        String tokenId = UUID.randomUUID().toString();
        anchor.saveLatestHash(FOREIGN_HASH);
        attempt(connection -> revokeIn(connection, tokenId));

        assertFalse(revocations().isRevoked(tokenId));
    }

    @Test
    public void appendAfter_AnchorNotInChain_ThrowsIllegalStateException() throws Exception {
        anchor.saveLatestHash(FOREIGN_HASH);

        assertThrows(IllegalStateException.class,
                () -> chain.appendAfter(connection -> revokeIn(connection, UUID.randomUUID().toString())));
    }

    @Test
    public void appendAfter_AnchorUnwritable_CommitsWork() throws Exception {
        String tokenId = UUID.randomUUID().toString();
        blockAnchorWrites();
        chain.appendAfter(connection -> revokeIn(connection, tokenId));

        assertTrue(revocations().isRevoked(tokenId));
    }

    @Test
    public void appendAfter_AnchorUnwritable_KeepsPreviousAnchor() throws Exception {
        Optional<String> previousAnchor = anchor.readLatestHash();
        blockAnchorWrites();
        chain.appendAfter(connection -> revokeIn(connection, UUID.randomUUID().toString()));

        assertEquals(previousAnchor, anchor.readLatestHash());
    }

    @Test
    public void append_AnchorUnwritable_ReturnsStoredHash() throws Exception {
        blockAnchorWrites();
        String hash = chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL));

        assertEquals(hash, latestHash());
    }

    @Test
    public void appendAfter_WorkClosesConnection_KeepsWorkFailure() throws Exception {
        Optional<Exception> failure = attempt(connection -> {
            connection.close();
            throw new SQLException(WORK_FAILED_MESSAGE);
        });

        assertEquals(Optional.of(WORK_FAILED_MESSAGE), failure.map(Exception::getMessage));
    }

    private void blockAnchorWrites() throws IOException {
        Files.createDirectory(folder.resolve(TEMPORARY_ANCHOR_FILE));
    }

    private Optional<Exception> attempt(AuditedTransaction<SQLException> transaction) throws Exception {
        Optional<Exception> failure = Optional.empty();
        try {
            chain.appendAfter(transaction);
        } catch (SQLException | IllegalStateException e) {
            failure = Optional.of(e);
        }

        return failure;
    }

    private AuditLogEntry revokeIn(Connection connection, String tokenId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(SQL_REVOKE_TOKEN)) {
            statement.setString(TOKEN_ID_PARAMETER, tokenId);
            statement.setLong(USER_ID_PARAMETER, seededUserId());
            statement.setTimestamp(EXPIRES_AT_PARAMETER, Timestamp.from(TestAuditEntries.TIMESTAMP));
            statement.executeUpdate();
        }

        return TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);
    }

    private long seededUserId() throws SQLException {
        return new UserRepository(connectionFactory).findCredentials(Username.of(SEEDED_USER))
                .orElseThrow(IllegalStateException::new).getId();
    }

    private RevokedTokenRepository revocations() {
        return new RevokedTokenRepository(connectionFactory);
    }

    private String latestHash() throws SQLException {
        return repository.findLatestRecord().map(AuditLogRecord::getCurrentHash).orElse(AuditEntryHasher.GENESIS_HASH);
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

    private AuditChainChecker chainChecker() {
        return new AuditChainChecker(new LockedChainInspection(chain, inspector()), auditLog());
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

    private void appendOwnEntries() throws Exception {
        for (int index = 0; index < APPENDED_ENTRIES; index++) {
            chain.append(TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL + index));
        }
    }
}
