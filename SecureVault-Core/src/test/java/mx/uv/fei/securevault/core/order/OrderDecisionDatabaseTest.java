package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.Optional;
import java.util.UUID;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderDecisionDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD is not set: skipping the MySQL test";
    private static final String AUTHORIZER = "autorizador1";
    private static final String SQL_FIND_DECISION =
            "SELECT o.estado, u.usuario, o.fecha_decision FROM ordenes o "
                    + "JOIN usuarios u ON u.id = o.autorizador_id WHERE o.folio = ?";
    private static final String SQL_FIND_ORDER_ID = "SELECT id FROM ordenes WHERE folio = ?";
    private static final String ID_COLUMN = "id";
    private static final int FOLIO_PARAMETER = 1;
    private static final String STATUS_COLUMN = "estado";
    private static final String AUTHORIZER_COLUMN = "usuario";
    private static final String DECIDED_AT_COLUMN = "fecha_decision";
    private static final LocalDateTime EXPECTED_DECIDED_AT = LocalDateTime.parse("2026-12-11T17:05:00.123");

    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;
    private OrderRepository repository;
    private Folio folio;
    private long requesterId;
    private long authorizerId;

    @BeforeEach
    public void connect() throws Exception {
        assumeTrue(System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE) != null, SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
        repository = new OrderRepository();
        folio = Folio.of(UUID.randomUUID().toString());
        requesterId = userId(TestOrders.REQUESTER);
        authorizerId = userId(AUTHORIZER);
    }

    @AfterEach
    public void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void recordDecision_PendingOrder_ReturnsTrue() throws Exception {
        assertTrue(decideOnce(Decision.APPROVE, authorizerId).wasRecorded());
    }

    @Test
    public void recordDecision_PendingOrder_StoresStatus() throws Exception {
        assertEquals(OrderStatus.REJECTED.getDatabaseValue(), decideOnce(Decision.REJECT, authorizerId).getStatus());
    }

    @Test
    public void recordDecision_PendingOrder_StoresAuthorizer() throws Exception {
        assertEquals(AUTHORIZER, decideOnce(Decision.APPROVE, authorizerId).getAuthorizer());
    }

    @Test
    public void recordDecision_PendingOrder_StoresSignedDecisionTime() throws Exception {
        assertEquals(EXPECTED_DECIDED_AT, decideOnce(Decision.APPROVE, authorizerId).getDecidedAt());
    }

    @Test
    public void findForAudit_DecidedOrder_ReadsDecisionTime() throws Exception {
        Optional<StoredDecision> decision = auditedAfter(true).getDecision();

        assertEquals(Optional.of(EXPECTED_DECIDED_AT.toInstant(ZoneOffset.UTC)),
                decision.flatMap(StoredDecision::getDecidedAt));
    }

    @Test
    public void findForAudit_DecidedOrder_ReadsAuthorizerKey() throws Exception {
        Optional<StoredDecision> decision = auditedAfter(true).getDecision();

        assertTrue(decision.flatMap(stored -> stored.getAuthorizer().getPublicKey()).isPresent());
    }

    @Test
    public void findForAudit_DecidedOrder_ReadsAuthorizerRole() throws Exception {
        Optional<StoredDecision> decision = auditedAfter(true).getDecision();

        assertEquals(Optional.of(Role.AUTHORIZER.getDatabaseValue()),
                decision.flatMap(stored -> stored.getAuthorizer().getRole()));
    }

    @Test
    public void findForAudit_PendingOrder_HasNoDecision() throws Exception {
        Optional<StoredDecision> decision = auditedAfter(false).getDecision();

        assertFalse(decision.isPresent());
    }

    @Test
    public void findOrderIds_InsertedOrder_IncludesIt() throws Exception {
        boolean listed;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                insertOrder(connection);
                listed = new StoredOrderRepository().findOrderIds(connection).contains(orderId(connection));
            } finally {
                connection.rollback();
            }
        }

        assertTrue(listed);
    }

    @Test
    public void recordDecision_UnknownFolio_ReturnsFalse() throws Exception {
        boolean recorded;
        try (Connection connection = connectionFactory.open()) {
            recorded = repository.recordDecision(connection, authorizerId, decisionOf(Decision.APPROVE));
        }

        assertFalse(recorded);
    }

    @Test
    public void recordDecision_DecidedOrder_ReturnsFalse() throws Exception {
        assertFalse(decideTwice());
    }

    @Test
    public void recordDecision_RequesterAsAuthorizer_ReturnsFalse() throws Exception {
        assertFalse(decideOnce(Decision.APPROVE, requesterId).wasRecorded());
    }

    private DecisionRow decideOnce(Decision decision, long deciderId) throws Exception {
        DecisionRow row;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                insertOrder(connection);
                boolean recorded = repository.recordDecision(connection, deciderId, decisionOf(decision));
                row = readDecision(connection, recorded);
            } finally {
                connection.rollback();
            }
        }

        return row;
    }

    private AuditedOrder auditedAfter(boolean decided) throws Exception {
        AuditedOrder audited;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                insertOrder(connection);
                if (decided) {
                    repository.recordDecision(connection, authorizerId, decisionOf(Decision.APPROVE));
                }
                audited = new StoredOrderRepository().findForAudit(connection, orderId(connection))
                        .orElseThrow(IllegalStateException::new);
            } finally {
                connection.rollback();
            }
        }

        return audited;
    }

    private long orderId(Connection connection) throws SQLException {
        long orderId;
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_ORDER_ID)) {
            statement.setString(FOLIO_PARAMETER, folio.getValue());
            try (ResultSet result = statement.executeQuery()) {
                result.next();
                orderId = result.getLong(ID_COLUMN);
            }
        }

        return orderId;
    }

    private boolean decideTwice() throws Exception {
        boolean secondRecorded;
        try (Connection connection = connectionFactory.open()) {
            connection.setAutoCommit(false);
            try {
                insertOrder(connection);
                repository.recordDecision(connection, authorizerId, decisionOf(Decision.APPROVE));
                secondRecorded = repository.recordDecision(connection, authorizerId, decisionOf(Decision.REJECT));
            } finally {
                connection.rollback();
            }
        }

        return secondRecorded;
    }

    private void insertOrder(Connection connection) throws Exception {
        NewOrder order = new NewOrder(folio, Amount.of(TestOrders.AMOUNT), Beneficiary.of(TestOrders.BENEFICIARY),
                Description.of(TestOrders.DESCRIPTION), OrderTimestamp.of(TestOrders.CREATED_AT),
                SupportingDocuments.of(Collections.singletonList(TestDocuments.pdf())));
        OrderSealer sealer = new OrderSealer(new FieldCipher(config.getDataKey()));
        repository.insert(connection, requesterId, sealer.seal(new SignedOrder(order, TestOrders.fixedSignature())));
    }

    private SignedDecision decisionOf(Decision decision) {
        return new SignedDecision(folio, TestDecisions.terms(decision), TestOrders.fixedSignature());
    }

    private DecisionRow readDecision(Connection connection, boolean recorded) throws SQLException {
        DecisionRow row = new DecisionRow(recorded, null, null, null);
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_DECISION)) {
            statement.setString(FOLIO_PARAMETER, folio.getValue());
            try (ResultSet result = statement.executeQuery()) {
                if (result.next()) {
                    row = new DecisionRow(recorded, result.getString(STATUS_COLUMN),
                            result.getString(AUTHORIZER_COLUMN),
                            result.getObject(DECIDED_AT_COLUMN, LocalDateTime.class));
                }
            }
        }

        return row;
    }

    private long userId(String username) throws SQLException {
        return new UserRepository(connectionFactory).findCredentials(Username.of(username))
                .orElseThrow(IllegalStateException::new).getId();
    }

    private static final class DecisionRow {

        private final boolean recorded;
        private final String status;
        private final String authorizer;
        private final LocalDateTime decidedAt;

        private DecisionRow(boolean recorded, String status, String authorizer, LocalDateTime decidedAt) {
            this.recorded = recorded;
            this.status = status;
            this.authorizer = authorizer;
            this.decidedAt = decidedAt;
        }

        private boolean wasRecorded() {
            return recorded;
        }

        private String getStatus() {
            return status;
        }

        private String getAuthorizer() {
            return authorizer;
        }

        private LocalDateTime getDecidedAt() {
            return decidedAt;
        }
    }
}
