package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class OrderRepository implements OrderStore {

    private static final String SQL_FIND_REQUESTER =
            "SELECT u.usuario, r.nombre, u.activo, u.llave_publica, "
                    + "EXISTS (SELECT 1 FROM tokens_revocados t WHERE t.jti = ?) AS revocado "
                    + "FROM usuarios u JOIN roles r ON r.id = u.rol_id WHERE u.id = ?";
    private static final String SQL_INSERT_ORDER =
            "INSERT INTO ordenes (folio, solicitante_id, monto_cifrado, beneficiario_cifrado, descripcion_cifrada, "
                    + "firma_solicitante, fecha_creacion) VALUES (?, ?, ?, ?, ?, ?, ?)";
    private static final String SQL_INSERT_DOCUMENT =
            "INSERT INTO orden_documentos (orden_id, indice, nombre_cifrado, hash, contenido_cifrado) "
                    + "VALUES (?, ?, ?, ?, ?)";
    private static final String SQL_RECORD_DECISION =
            "UPDATE ordenes SET estado = ?, autorizador_id = ?, firma_autorizador = ?, fecha_decision = ? "
                    + "WHERE folio = ? AND estado = ? AND solicitante_id <> ?";
    private static final int DECISION_STATUS_PARAMETER = 1;
    private static final int DECISION_AUTHORIZER_PARAMETER = 2;
    private static final int DECISION_SIGNATURE_PARAMETER = 3;
    private static final int DECIDED_AT_PARAMETER = 4;
    private static final int DECISION_FOLIO_PARAMETER = 5;
    private static final int PENDING_STATUS_PARAMETER = 6;
    private static final int NOT_REQUESTER_PARAMETER = 7;
    private static final int ONE_ROW = 1;
    private static final int TOKEN_ID_PARAMETER = 1;
    private static final int USER_ID_PARAMETER = 2;
    private static final String USERNAME_COLUMN = "usuario";
    private static final String ROLE_COLUMN = "nombre";
    private static final String ACTIVE_COLUMN = "activo";
    private static final String PUBLIC_KEY_COLUMN = "llave_publica";
    private static final String REVOKED_COLUMN = "revocado";
    private static final int FOLIO_PARAMETER = 1;
    private static final int REQUESTER_PARAMETER = 2;
    private static final int AMOUNT_PARAMETER = 3;
    private static final int BENEFICIARY_PARAMETER = 4;
    private static final int DESCRIPTION_PARAMETER = 5;
    private static final int SIGNATURE_PARAMETER = 6;
    private static final int CREATED_AT_PARAMETER = 7;
    private static final int GENERATED_ID_COLUMN = 1;
    private static final int ORDER_ID_PARAMETER = 1;
    private static final int INDEX_PARAMETER = 2;
    private static final int NAME_PARAMETER = 3;
    private static final int HASH_PARAMETER = 4;
    private static final int CONTENT_PARAMETER = 5;
    private static final int DUPLICATE_KEY_ERROR = 1062;
    private static final String UNKNOWN_ROLE_MESSAGE = "Unknown role in the users table";
    private static final String MISSING_ID_MESSAGE = "The new order has no generated id";

    @Override
    public Optional<RequesterAccount> findRequester(Connection connection, SessionClaims session) throws SQLException {
        Optional<RequesterAccount> account = Optional.empty();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_REQUESTER)) {
            statement.setString(TOKEN_ID_PARAMETER, session.getTokenId());
            statement.setLong(USER_ID_PARAMETER, session.getUserId());
            try (ResultSet row = statement.executeQuery()) {
                if (row.next()) {
                    account = Optional.of(readAccount(row));
                }
            }
        }

        return account;
    }

    @Override
    public void insert(Connection connection, long requesterId, SealedOrder order)
            throws SQLException, OrderRefusedException {
        long orderId = insertOrder(connection, requesterId, order);
        for (SealedDocument document : order.getDocuments()) {
            insertDocument(connection, orderId, document);
        }
    }

    @Override
    public boolean recordDecision(Connection connection, long authorizerId, SignedDecision decision)
            throws SQLException {
        DecisionTerms terms = decision.getTerms();
        int updatedRows;
        try (PreparedStatement statement = connection.prepareStatement(SQL_RECORD_DECISION)) {
            statement.setString(DECISION_STATUS_PARAMETER, terms.getDecision().getStatus().getDatabaseValue());
            statement.setLong(DECISION_AUTHORIZER_PARAMETER, authorizerId);
            statement.setBytes(DECISION_SIGNATURE_PARAMETER, decision.getSignature().getBytes());
            statement.setObject(DECIDED_AT_PARAMETER,
                    LocalDateTime.ofInstant(terms.getDecidedAt().getInstant(), ZoneOffset.UTC));
            statement.setString(DECISION_FOLIO_PARAMETER, decision.getFolio().getValue());
            statement.setString(PENDING_STATUS_PARAMETER, OrderStatus.PENDING.getDatabaseValue());
            statement.setLong(NOT_REQUESTER_PARAMETER, authorizerId);
            updatedRows = statement.executeUpdate();
        }

        return updatedRows == ONE_ROW;
    }

    private long insertOrder(Connection connection, long requesterId, SealedOrder order)
            throws SQLException, OrderRefusedException {
        long orderId;
        try (PreparedStatement statement = connection.prepareStatement(SQL_INSERT_ORDER,
                Statement.RETURN_GENERATED_KEYS)) {
            bindOrder(statement, requesterId, order);
            statement.executeUpdate();
            orderId = generatedId(statement);
        } catch (SQLIntegrityConstraintViolationException e) {
            if (e.getErrorCode() != DUPLICATE_KEY_ERROR) {
                throw e;
            }
            throw new OrderRefusedException(OrderRefusal.DUPLICATE_FOLIO, e);
        }

        return orderId;
    }

    private void bindOrder(PreparedStatement statement, long requesterId, SealedOrder order) throws SQLException {
        NewOrder newOrder = order.getSigned().getOrder();
        statement.setString(FOLIO_PARAMETER, newOrder.getFolio().getValue());
        statement.setLong(REQUESTER_PARAMETER, requesterId);
        statement.setBytes(AMOUNT_PARAMETER, order.getAmount());
        statement.setBytes(BENEFICIARY_PARAMETER, order.getBeneficiary());
        statement.setBytes(DESCRIPTION_PARAMETER, order.getDescription());
        statement.setBytes(SIGNATURE_PARAMETER, order.getSigned().getSignature().getBytes());
        statement.setObject(CREATED_AT_PARAMETER,
                LocalDateTime.ofInstant(newOrder.getCreatedAt().getInstant(), ZoneOffset.UTC));
    }

    private long generatedId(PreparedStatement statement) throws SQLException {
        long orderId;
        try (ResultSet keys = statement.getGeneratedKeys()) {
            if (!keys.next()) {
                throw new SQLException(MISSING_ID_MESSAGE);
            }
            orderId = keys.getLong(GENERATED_ID_COLUMN);
        }

        return orderId;
    }

    private void insertDocument(Connection connection, long orderId, SealedDocument document) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(SQL_INSERT_DOCUMENT)) {
            statement.setLong(ORDER_ID_PARAMETER, orderId);
            statement.setInt(INDEX_PARAMETER, document.getIndex().getValue());
            statement.setBytes(NAME_PARAMETER, document.getName());
            statement.setString(HASH_PARAMETER, document.getHash().getValue());
            statement.setBytes(CONTENT_PARAMETER, document.getContent());
            statement.executeUpdate();
        }
    }

    private RequesterAccount readAccount(ResultSet row) throws SQLException {
        Role role = Role.fromDatabaseValue(row.getString(ROLE_COLUMN))
                .orElseThrow(() -> new IllegalStateException(UNKNOWN_ROLE_MESSAGE));

        return new RequesterAccount(row.getString(USERNAME_COLUMN), role, row.getBoolean(ACTIVE_COLUMN),
                row.getBoolean(REVOKED_COLUMN), Optional.ofNullable(row.getBytes(PUBLIC_KEY_COLUMN)));
    }
}
