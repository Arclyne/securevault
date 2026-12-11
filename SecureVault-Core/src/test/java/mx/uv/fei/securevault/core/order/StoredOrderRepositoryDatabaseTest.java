package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class StoredOrderRepositoryDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD is not set: skipping the MySQL test";
    private static final String KEY_NOT_LOADED_MESSAGE = "operador1 does not hold the fixture key: skipping";
    private static final String FIXED_ORDER_STORED_MESSAGE =
            "The fixed order is already stored: reload sql/securevault.sql to run this test";
    private static final String SQL_COUNT_ORDERS = "SELECT COUNT(*) FROM ordenes WHERE folio = ?";
    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T16:58:00Z");
    private static final String OLDER_CREATED_AT = "2026-12-11T16:00:00.000Z";
    private static final String OLDEST_CREATED_AT = "2001-01-01T00:00:00.000Z";
    private static final String AUTHORIZER = "autorizador1";
    private static final String SQL_DECIDE_ORDER = "UPDATE ordenes SET estado = ?, autorizador_id = ?, "
            + "firma_autorizador = ?, fecha_decision = ? WHERE folio = ?";
    private static final int STATUS_PARAMETER = 1;
    private static final int AUTHORIZER_PARAMETER = 2;
    private static final int AUTHORIZER_SIGNATURE_PARAMETER = 3;
    private static final int DECIDED_AT_PARAMETER = 4;
    private static final int DECIDED_FOLIO_PARAMETER = 5;
    private static final int FIRST_PARAMETER = 1;
    private static final int FIRST_COLUMN = 1;
    private static final int ONE_ORDER = 1;
    private static final long NO_ROWS = 0L;
    private static final List<Integer> FIRST_TWO_INDEXES = Arrays.asList(1, 2);
    private static final Folio FOLIO = Folio.of(TestOrders.FOLIO);

    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;
    private StoredOrderRepository repository;
    private OrderOpener opener;
    private OrderIntake intake;
    private OrderSealer sealer;
    private SessionClaims requester;
    private Folio otherFolio;

    @BeforeEach
    public void connect() throws Exception {
        assumeTrue(System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE) != null, SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
        FieldCipher cipher = new FieldCipher(config.getDataKey());
        repository = new StoredOrderRepository();
        opener = new OrderOpener(cipher, new SignatureVerifier());
        intake = new OrderIntake(cipher, new SignatureVerifier());
        sealer = new OrderSealer(cipher);
        otherFolio = Folio.of(UUID.randomUUID().toString());
        requester = operatorClaims();
        byte[] certificateKey = TestOrders.certificateKey().getEncoded();
        assumeTrue(storedKey().filter(key -> Arrays.equals(certificateKey, key)).isPresent(), KEY_NOT_LOADED_MESSAGE);
    }

    @AfterEach
    public void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void findByFolio_FixedVector_OpensWithValidSignature() throws Exception {
        assertEquals(FOLIO, opener.open(storedFixedVector()).getOrder().getFolio());
    }

    @Test
    public void findByFolio_FixedVector_KeepsCreatedAt() throws Exception {
        assertEquals(TestOrders.CREATED_AT, opener.open(storedFixedVector()).getOrder().getCreatedAt().getValue());
    }

    @Test
    public void findByFolio_FixedVector_ReadsPendingStatus() throws Exception {
        assertEquals(OrderStatus.PENDING.getDatabaseValue(), storedFixedVector().getStatus());
    }

    @Test
    public void findByFolio_FixedVector_ReadsRequester() throws Exception {
        assertEquals(TestOrders.REQUESTER, storedFixedVector().getRequester());
    }

    @Test
    public void findByFolio_FixedVector_ReadsOneDocument() throws Exception {
        assertEquals(ONE_ORDER, storedFixedVector().getDocuments().size());
    }

    @Test
    public void findByFolio_UnknownFolio_ReturnsEmpty() throws Exception {
        Optional<StoredOrder> stored;
        try (Connection connection = connectionFactory.open()) {
            stored = repository.findByFolio(connection, Folio.of(UUID.randomUUID().toString()));
        }

        assertEquals(Optional.empty(), stored);
    }

    @Test
    public void findByFolio_TwoDocuments_ReadsThemInIndexOrder() throws Exception {
        StoredOrder stored;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeOtherOrder(connection, TestOrders.CREATED_AT,
                        SupportingDocuments.of(Arrays.asList(TestDocuments.pdf(), TestDocuments.png())));
                stored = repository.findByFolio(connection, otherFolio).orElseThrow(IllegalStateException::new);
            } finally {
                connection.rollback();
            }
        }

        assertEquals(FIRST_TWO_INDEXES,
                stored.getDocuments().stream().map(StoredDocument::getIndex).collect(Collectors.toList()));
    }

    @Test
    public void findPending_FixedVector_ListsIt() throws Exception {
        List<String> folios = pendingFolios(OrderReader.MAX_PENDING_ORDERS);

        assertTrue(folios.contains(TestOrders.FOLIO));
    }

    @Test
    public void findPending_OlderOrder_ListsItFirst() throws Exception {
        List<String> folios = pendingFolios(OrderReader.MAX_PENDING_ORDERS).stream()
                .filter(folio -> folio.equals(TestOrders.FOLIO) || folio.equals(otherFolio.getValue()))
                .collect(Collectors.toList());

        assertEquals(Arrays.asList(otherFolio.getValue(), TestOrders.FOLIO), folios);
    }

    @Test
    public void findPending_FixedVector_OpensAmount() throws Exception {
        StoredSummary summary = pendingWithFixedVector(OrderReader.MAX_PENDING_ORDERS).stream()
                .filter(stored -> stored.getFolio().equals(TestOrders.FOLIO)).findFirst()
                .orElseThrow(IllegalStateException::new);

        assertEquals(Amount.of(TestOrders.AMOUNT).getValue(), opener.openSummary(summary).getAmount().getValue());
    }

    @Test
    public void findByFolio_ApprovedOrder_ReadsApprovedStatus() throws Exception {
        StoredOrder stored;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeOtherOrder(connection, OLDEST_CREATED_AT,
                        SupportingDocuments.of(Arrays.asList(TestDocuments.pdf())));
                approveOtherOrder(connection);
                stored = repository.findByFolio(connection, otherFolio).orElseThrow(IllegalStateException::new);
            } finally {
                connection.rollback();
            }
        }

        assertEquals(OrderStatus.APPROVED.getDatabaseValue(), stored.getStatus());
    }

    @Test
    public void findPending_ApprovedOrder_IsNotListed() throws Exception {
        List<StoredSummary> pending;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeOtherOrder(connection, OLDEST_CREATED_AT,
                        SupportingDocuments.of(Arrays.asList(TestDocuments.pdf())));
                approveOtherOrder(connection);
                pending = repository.findPending(connection, OrderReader.MAX_PENDING_ORDERS);
            } finally {
                connection.rollback();
            }
        }

        assertFalse(pending.stream().anyMatch(summary -> summary.getFolio().equals(otherFolio.getValue())));
    }

    @Test
    public void findPending_LimitOfOne_ReturnsOneOrder() throws Exception {
        assertEquals(ONE_ORDER, pendingWithFixedVector(ONE_ORDER).size());
    }

    private StoredOrder storedFixedVector() throws Exception {
        StoredOrder stored;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeFixedVector(connection);
                stored = repository.findByFolio(connection, FOLIO).orElseThrow(IllegalStateException::new);
            } finally {
                connection.rollback();
            }
        }

        return stored;
    }

    private List<String> pendingFolios(int limit) throws Exception {
        return pendingWithFixedVector(limit).stream().map(StoredSummary::getFolio).collect(Collectors.toList());
    }

    private List<StoredSummary> pendingWithFixedVector(int limit) throws Exception {
        List<StoredSummary> pending;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                writeFixedVector(connection);
                writeOtherOrder(connection, OLDER_CREATED_AT,
                        SupportingDocuments.of(Arrays.asList(TestDocuments.pdf())));
                pending = repository.findPending(connection, limit);
            } finally {
                connection.rollback();
            }
        }

        return pending;
    }

    private void writeFixedVector(Connection connection) throws Exception {
        assumeTrue(countOrders(connection) == NO_ROWS, FIXED_ORDER_STORED_MESSAGE);
        intake.prepare(TestOrders.fixedVector(), requester).writeTo(connection);
    }

    private void writeOtherOrder(Connection connection, String createdAt, SupportingDocuments documents)
            throws Exception {
        NewOrder order = new NewOrder(otherFolio, Amount.of(TestOrders.AMOUNT), Beneficiary.of(TestOrders.BENEFICIARY),
                Description.of(TestOrders.DESCRIPTION), OrderTimestamp.of(createdAt), documents);
        new OrderRepository().insert(connection, requester.getUserId(),
                sealer.seal(new SignedOrder(order, TestOrders.fixedSignature())));
    }

    private void approveOtherOrder(Connection connection) throws SQLException {
        long authorizerId = new UserRepository(connectionFactory).findCredentials(Username.of(AUTHORIZER))
                .orElseThrow(IllegalStateException::new).getId();
        try (PreparedStatement statement = connection.prepareStatement(SQL_DECIDE_ORDER)) {
            statement.setString(STATUS_PARAMETER, OrderStatus.APPROVED.getDatabaseValue());
            statement.setLong(AUTHORIZER_PARAMETER, authorizerId);
            statement.setBytes(AUTHORIZER_SIGNATURE_PARAMETER, TestOrders.fixedSignature().getBytes());
            statement.setObject(DECIDED_AT_PARAMETER, LocalDateTime.ofInstant(ISSUED_AT, ZoneOffset.UTC));
            statement.setString(DECIDED_FOLIO_PARAMETER, otherFolio.getValue());
            statement.executeUpdate();
        }
    }

    private static long countOrders(Connection connection) throws SQLException {
        long count;
        try (PreparedStatement statement = connection.prepareStatement(SQL_COUNT_ORDERS)) {
            statement.setString(FIRST_PARAMETER, TestOrders.FOLIO);
            try (ResultSet row = statement.executeQuery()) {
                row.next();
                count = row.getLong(FIRST_COLUMN);
            }
        }

        return count;
    }

    private SessionClaims operatorClaims() throws SQLException {
        long userId = new UserRepository(connectionFactory).findCredentials(Username.of(TestOrders.REQUESTER))
                .orElseThrow(IllegalStateException::new).getId();

        return new SessionClaims(userId, Username.of(TestOrders.REQUESTER), Role.OPERATOR,
                UUID.randomUUID().toString(), ISSUED_AT, ISSUED_AT.plus(TokenCodec.LIFETIME));
    }

    private Optional<byte[]> storedKey() throws SQLException {
        Optional<RequesterAccount> account;
        try (Connection connection = connectionFactory.open()) {
            account = new OrderRepository().findRequester(connection, requester);
        }

        return account.flatMap(RequesterAccount::getPublicKey);
    }
}
