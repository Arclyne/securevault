package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

import mx.uv.fei.securevault.core.audit.AuditAnchor;
import mx.uv.fei.securevault.core.audit.AuditChain;
import mx.uv.fei.securevault.core.audit.AuditEntryHasher;
import mx.uv.fei.securevault.core.audit.AuditLog;
import mx.uv.fei.securevault.core.audit.AuditLogRecord;
import mx.uv.fei.securevault.core.audit.AuditLogRepository;
import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.DocumentIndex;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.RevokedTokenRepository;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class OrderInsertionDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String ANCHOR_FILE = "security-log.anchor";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD or SV_LOG_KEY is not set: skipping the MySQL test";
    private static final String KEY_NOT_LOADED_MESSAGE = "operador1 does not hold the fixture key: skipping";
    private static final String KEY_LOADED_MESSAGE = "operador2 already holds a key: skipping";
    private static final String FIXED_ORDER_STORED_MESSAGE =
            "The fixed order is already stored: reload sql/securevault.sql to run this test";
    private static final String NO_ROW_MESSAGE = "The query returned no row";
    private static final String SOURCE_IP = "192.168.10.20";
    private static final String REQUESTER = "operador1";
    private static final String USER_WITHOUT_KEY = "operador2";
    private static final String STORED_CREATED_AT = "2026-12-11 17:00:00.000000";
    private static final String NORMALIZED_AMOUNT = "1500.00";
    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T16:58:00Z");
    private static final long UNKNOWN_USER_ID = Long.MAX_VALUE;
    private static final long ONE_ROW = 1L;
    private static final long NO_ROWS = 0L;
    private static final int FIRST_PARAMETER = 1;
    private static final int FIRST_COLUMN = 1;
    private static final String SQL_COUNT_ORDERS = "SELECT COUNT(*) FROM ordenes WHERE folio = ?";
    private static final String SQL_CREATED_AT =
            "SELECT DATE_FORMAT(fecha_creacion, '%Y-%m-%d %H:%i:%s.%f') FROM ordenes WHERE folio = ?";
    private static final String SQL_REQUESTER = "SELECT solicitante_id FROM ordenes WHERE folio = ?";
    private static final String SQL_AMOUNT = "SELECT monto_cifrado FROM ordenes WHERE folio = ?";
    private static final String SQL_SIGNATURE = "SELECT firma_solicitante FROM ordenes WHERE folio = ?";
    private static final String SQL_DOCUMENT_HASH =
            "SELECT d.hash FROM orden_documentos d JOIN ordenes o ON o.id = d.orden_id WHERE o.folio = ?";
    private static final String SQL_DOCUMENT_CONTENT =
            "SELECT d.contenido_cifrado FROM orden_documentos d JOIN ordenes o ON o.id = d.orden_id WHERE o.folio = ?";
    private static final Folio FOLIO = Folio.of(TestOrders.FOLIO);
    private static final DocumentIndex FIRST_DOCUMENT = DocumentIndex.of(DocumentIndex.FIRST);

    @TempDir
    Path folder;

    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;
    private AuditLogRepository auditRepository;
    private FieldCipher cipher;
    private AuditLog auditLog;
    private OrderIntake intake;
    private SessionClaims requester;
    private String hashBeforeTest;

    @BeforeEach
    public void connect() throws Exception {
        assumeTrue(hasVariable(AppConfigLoader.DB_PASSWORD_VARIABLE)
                && hasVariable(AppConfigLoader.SECURITY_LOG_KEY_VARIABLE), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
        auditRepository = new AuditLogRepository(connectionFactory);
        cipher = new FieldCipher(config.getDataKey());
        AuditAnchor anchor = new AuditAnchor(folder.resolve(ANCHOR_FILE));
        Optional<String> latestHash = auditRepository.findLatestRecord().map(AuditLogRecord::getCurrentHash);
        if (latestHash.isPresent()) {
            anchor.saveLatestHash(latestHash.get());
        }
        auditLog = new AuditLog(new AuditChain(auditRepository, new AuditEntryHasher(config.getSecurityLogKey()),
                anchor), Clock.fixed(ISSUED_AT, ZoneOffset.UTC));
        intake = new OrderIntake(cipher, new SignatureVerifier());
        requester = claimsFor(REQUESTER, Role.OPERATOR);
        byte[] certificateKey = TestOrders.certificateKey().getEncoded();
        assumeTrue(storedKeyOf(requester).filter(key -> Arrays.equals(certificateKey, key)).isPresent(),
                KEY_NOT_LOADED_MESSAGE);
        hashBeforeTest = latestHash();
    }

    @AfterEach
    public void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void writeTo_FixedVector_StoresOneOrder() throws Exception {
        assertEquals(ONE_ROW, valueStoredBy(SQL_COUNT_ORDERS));
    }

    @Test
    public void writeTo_FixedVector_StoresSignedCreatedAtInUtc() throws Exception {
        assertEquals(STORED_CREATED_AT, valueStoredBy(SQL_CREATED_AT));
    }

    @Test
    public void writeTo_FixedVector_StoresRequester() throws Exception {
        assertEquals(requester.getUserId(), ((Number) valueStoredBy(SQL_REQUESTER)).longValue());
    }

    @Test
    public void writeTo_FixedVector_EncryptsAmountBoundToFolio() throws Exception {
        byte[] amount = cipher.decrypt((byte[]) valueStoredBy(SQL_AMOUNT), OrderFieldLocations.amount(FOLIO));

        assertEquals(NORMALIZED_AMOUNT, new String(amount, StandardCharsets.UTF_8));
    }

    @Test
    public void writeTo_FixedVector_StoresSignature() throws Exception {
        assertArrayEquals(TestOrders.fixedSignature().getBytes(), (byte[]) valueStoredBy(SQL_SIGNATURE));
    }

    @Test
    public void writeTo_FixedVector_KeepsDocumentHashInClear() throws Exception {
        assertEquals(TestDocuments.pdf().getHash().getValue(), valueStoredBy(SQL_DOCUMENT_HASH));
    }

    @Test
    public void writeTo_FixedVector_EncryptsDocumentContent() throws Exception {
        byte[] content = cipher.decrypt((byte[]) valueStoredBy(SQL_DOCUMENT_CONTENT),
                OrderFieldLocations.documentContent(FOLIO, FIRST_DOCUMENT));

        assertArrayEquals(TestDocuments.pdfContent(), content);
    }

    @Test
    public void writeTo_SameFolioTwice_RefusesDuplicate() throws Exception {
        assertEquals(Optional.of(OrderRefusal.DUPLICATE_FOLIO), secondWriteRefusal());
    }

    @Test
    public void storeOrder_SignatureOfOtherFolio_RefusesSignature() throws Exception {
        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE), refusalOf(forgedOrder(), requester));
    }

    @Test
    public void storeOrder_SignatureOfOtherFolio_StoresNoOrder() throws Exception {
        SignedOrder forged = forgedOrder();
        refusalOf(forged, requester);

        assertEquals(NO_ROWS, countOf(SQL_COUNT_ORDERS, forged.getOrder().getFolio().getValue()));
    }

    @Test
    public void storeOrder_SignatureOfOtherFolio_AppendsNothing() throws Exception {
        refusalOf(forgedOrder(), requester);

        assertEquals(hashBeforeTest, latestHash());
    }

    @Test
    public void storeOrder_RevokedToken_RefusesRevokedSession() throws Exception {
        new RevokedTokenRepository(connectionFactory).revoke(requester);

        assertEquals(Optional.of(OrderRefusal.SESSION_REVOKED), refusalOf(forgedOrder(), requester));
    }

    @Test
    public void storeOrder_OtherRole_RefusesChangedAccount() throws Exception {
        SessionClaims authorizerClaims = claimsFor(REQUESTER, Role.AUTHORIZER);

        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(forgedOrder(), authorizerClaims));
    }

    @Test
    public void storeOrder_UnknownUser_RefusesChangedAccount() throws Exception {
        SessionClaims unknownClaims = new SessionClaims(UNKNOWN_USER_ID, requester.getUsername(), Role.OPERATOR,
                UUID.randomUUID().toString(), ISSUED_AT, ISSUED_AT.plus(TokenCodec.LIFETIME));

        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(forgedOrder(), unknownClaims));
    }

    @Test
    public void storeOrder_UserWithoutKey_RefusesUnavailableKey() throws Exception {
        SessionClaims claims = claimsFor(USER_WITHOUT_KEY, Role.OPERATOR);
        assumeFalse(storedKeyOf(claims).isPresent(), KEY_LOADED_MESSAGE);

        assertEquals(Optional.of(OrderRefusal.PUBLIC_KEY_UNAVAILABLE), refusalOf(forgedOrder(), claims));
    }

    private Object valueStoredBy(String sql) throws Exception {
        Object value;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeFixedVector(connection);
                value = valueOf(connection, sql, TestOrders.FOLIO);
            } finally {
                connection.rollback();
            }
        }

        return value;
    }

    private Optional<OrderRefusal> secondWriteRefusal() throws Exception {
        Optional<OrderRefusal> refusal = Optional.empty();
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeFixedVector(connection);
                intake.prepare(TestOrders.fixedVector(), requester).writeTo(connection);
            } catch (OrderRefusedException e) {
                refusal = Optional.of(e.getRefusal());
            } finally {
                connection.rollback();
            }
        }

        return refusal;
    }

    private void writeFixedVector(Connection connection) throws Exception {
        long stored = ((Number) valueOf(connection, SQL_COUNT_ORDERS, TestOrders.FOLIO)).longValue();
        assumeTrue(stored == NO_ROWS, FIXED_ORDER_STORED_MESSAGE);
        intake.prepare(TestOrders.fixedVector(), requester).writeTo(connection);
    }

    private Optional<OrderRefusal> refusalOf(SignedOrder order, SessionClaims claims) throws Exception {
        Optional<OrderRefusal> refusal = Optional.empty();
        try {
            auditLog.storeOrder(SOURCE_IP, claims, intake.prepare(order, claims));
        } catch (OrderRefusedException e) {
            refusal = Optional.of(e.getRefusal());
        }

        return refusal;
    }

    private static SignedOrder forgedOrder() {
        return new SignedOrder(TestOrders.withFolio(UUID.randomUUID().toString(), TestDocuments.pdf()),
                TestOrders.fixedSignature());
    }

    private SessionClaims claimsFor(String username, Role role) throws SQLException {
        long userId = new UserRepository(connectionFactory).findCredentials(Username.of(username))
                .orElseThrow(IllegalStateException::new).getId();

        return new SessionClaims(userId, Username.of(username), role, UUID.randomUUID().toString(), ISSUED_AT,
                ISSUED_AT.plus(TokenCodec.LIFETIME));
    }

    private Optional<byte[]> storedKeyOf(SessionClaims claims) throws SQLException {
        Optional<RequesterAccount> account;
        try (Connection connection = connectionFactory.open()) {
            account = new OrderRepository().findRequester(connection, claims);
        }

        return account.flatMap(RequesterAccount::getPublicKey);
    }

    private long countOf(String sql, String parameter) throws SQLException {
        long count;
        try (Connection connection = connectionFactory.open()) {
            count = ((Number) valueOf(connection, sql, parameter)).longValue();
        }

        return count;
    }

    private static Object valueOf(Connection connection, String sql, String parameter) throws SQLException {
        Object value;
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(FIRST_PARAMETER, parameter);
            try (ResultSet row = statement.executeQuery()) {
                if (!row.next()) {
                    throw new IllegalStateException(NO_ROW_MESSAGE);
                }
                value = row.getObject(FIRST_COLUMN);
            }
        }

        return value;
    }

    private String latestHash() throws SQLException {
        return auditRepository.findLatestRecord().map(AuditLogRecord::getCurrentHash)
                .orElse(AuditEntryHasher.GENESIS_HASH);
    }

    private static boolean hasVariable(String variable) {
        String value = System.getenv(variable);

        return value != null && !value.isEmpty();
    }
}
