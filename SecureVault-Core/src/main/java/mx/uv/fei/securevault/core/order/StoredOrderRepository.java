package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderStatus;


final class StoredOrderRepository implements OrderLookup, OrderAuditLookup {

    private static final String SQL_FIND_PENDING =
            "SELECT o.folio, u.usuario, o.monto_cifrado, o.fecha_creacion FROM ordenes o "
                    + "JOIN usuarios u ON u.id = o.solicitante_id WHERE o.estado = ? "
                    + "ORDER BY o.fecha_creacion, o.id LIMIT ?";
    private static final String ORDER_COLUMNS =
            "SELECT o.id, o.folio, u.usuario, u.llave_publica, o.monto_cifrado, o.beneficiario_cifrado, "
                    + "o.descripcion_cifrada, o.firma_solicitante, o.fecha_creacion, o.estado";
    private static final String SQL_FIND_ORDER = ORDER_COLUMNS
            + " FROM ordenes o JOIN usuarios u ON u.id = o.solicitante_id WHERE o.folio = ?";
    private static final String SQL_FIND_ORDER_IDS = "SELECT id FROM ordenes ORDER BY id";
    private static final String SQL_FIND_ORDER_FOR_AUDIT = ORDER_COLUMNS
            + ", o.autorizador_id, a.usuario AS autorizador, ra.nombre AS rol_autorizador, "
            + "a.llave_publica AS llave_autorizador, o.firma_autorizador, o.fecha_decision FROM ordenes o "
            + "LEFT JOIN usuarios u ON u.id = o.solicitante_id LEFT JOIN usuarios a ON a.id = o.autorizador_id "
            + "LEFT JOIN roles ra ON ra.id = a.rol_id WHERE o.id = ?";
    private static final String SQL_FIND_DOCUMENTS =
            "SELECT indice, nombre_cifrado, hash, contenido_cifrado FROM orden_documentos "
                    + "WHERE orden_id = ? ORDER BY indice";
    private static final int STATUS_PARAMETER = 1;
    private static final int LIMIT_PARAMETER = 2;
    private static final int FOLIO_PARAMETER = 1;
    private static final int ORDER_ID_PARAMETER = 1;
    private static final String ID_COLUMN = "id";
    private static final String FOLIO_COLUMN = "folio";
    private static final String REQUESTER_COLUMN = "usuario";
    private static final String PUBLIC_KEY_COLUMN = "llave_publica";
    private static final String AMOUNT_COLUMN = "monto_cifrado";
    private static final String BENEFICIARY_COLUMN = "beneficiario_cifrado";
    private static final String DESCRIPTION_COLUMN = "descripcion_cifrada";
    private static final String SIGNATURE_COLUMN = "firma_solicitante";
    private static final String CREATED_AT_COLUMN = "fecha_creacion";
    private static final String STATUS_COLUMN = "estado";
    private static final String INDEX_COLUMN = "indice";
    private static final String NAME_COLUMN = "nombre_cifrado";
    private static final String HASH_COLUMN = "hash";
    private static final String CONTENT_COLUMN = "contenido_cifrado";
    private static final String AUTHORIZER_KEY_COLUMN = "llave_autorizador";
    private static final String AUTHORIZER_ID_COLUMN = "autorizador_id";
    private static final String AUTHORIZER_COLUMN = "autorizador";
    private static final String AUTHORIZER_ROLE_COLUMN = "rol_autorizador";
    private static final String AUTHORIZER_SIGNATURE_COLUMN = "firma_autorizador";
    private static final String DECIDED_AT_COLUMN = "fecha_decision";

    @Override
    public List<StoredSummary> findPending(Connection connection, int limit) throws SQLException {
        List<StoredSummary> summaries = new ArrayList<>();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_PENDING)) {
            statement.setString(STATUS_PARAMETER, OrderStatus.PENDING.getDatabaseValue());
            statement.setInt(LIMIT_PARAMETER, limit);
            try (ResultSet row = statement.executeQuery()) {
                while (row.next()) {
                    summaries.add(readSummary(row));
                }
            }
        }

        return summaries;
    }

    @Override
    public Optional<StoredOrder> findByFolio(Connection connection, Folio folio) throws SQLException {
        Optional<StoredOrder> order = Optional.empty();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_ORDER)) {
            statement.setString(FOLIO_PARAMETER, folio.getValue());
            try (ResultSet row = statement.executeQuery()) {
                if (row.next()) {
                    order = Optional.of(readOrder(connection, row));
                }
            }
        }

        return order;
    }

    @Override
    public List<Long> findOrderIds(Connection connection) throws SQLException {
        List<Long> orderIds = new ArrayList<>();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_ORDER_IDS);
             ResultSet row = statement.executeQuery()) {
            while (row.next()) {
                orderIds.add(row.getLong(ID_COLUMN));
            }
        }

        return orderIds;
    }

    @Override
    public Optional<AuditedOrder> findForAudit(Connection connection, long orderId) throws SQLException {
        Optional<AuditedOrder> order = Optional.empty();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_ORDER_FOR_AUDIT)) {
            statement.setLong(ORDER_ID_PARAMETER, orderId);
            try (ResultSet row = statement.executeQuery()) {
                if (row.next()) {
                    order = Optional.of(new AuditedOrder(readOrder(connection, row), readDecision(row)));
                }
            }
        }

        return order;
    }

    private static Optional<StoredDecision> readDecision(ResultSet row) throws SQLException {
        Optional<Long> authorizerId = Optional.ofNullable(row.getObject(AUTHORIZER_ID_COLUMN, Long.class));
        Optional<byte[]> signature = Optional.ofNullable(row.getBytes(AUTHORIZER_SIGNATURE_COLUMN));
        Optional<Instant> decidedAt = Optional.ofNullable(row.getObject(DECIDED_AT_COLUMN, LocalDateTime.class))
                .map(value -> value.toInstant(ZoneOffset.UTC));
        Optional<StoredDecision> decision = Optional.empty();
        if (authorizerId.isPresent() || signature.isPresent() || decidedAt.isPresent()) {
            decision = Optional.of(new StoredDecision(new StoredAuthorizer(
                    Optional.ofNullable(row.getString(AUTHORIZER_COLUMN)),
                    Optional.ofNullable(row.getString(AUTHORIZER_ROLE_COLUMN)),
                    Optional.ofNullable(row.getBytes(AUTHORIZER_KEY_COLUMN))), signature, decidedAt));
        }

        return decision;
    }

    private StoredOrder readOrder(Connection connection, ResultSet row) throws SQLException {
        return new StoredOrder(readSummary(row), Optional.ofNullable(row.getBytes(PUBLIC_KEY_COLUMN)),
                row.getBytes(BENEFICIARY_COLUMN), row.getBytes(DESCRIPTION_COLUMN), row.getBytes(SIGNATURE_COLUMN),
                row.getString(STATUS_COLUMN), findDocuments(connection, row.getLong(ID_COLUMN)));
    }

    private List<StoredDocument> findDocuments(Connection connection, long orderId) throws SQLException {
        List<StoredDocument> documents = new ArrayList<>();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_DOCUMENTS)) {
            statement.setLong(ORDER_ID_PARAMETER, orderId);
            try (ResultSet row = statement.executeQuery()) {
                while (row.next()) {
                    documents.add(new StoredDocument(row.getInt(INDEX_COLUMN), row.getBytes(NAME_COLUMN),
                            row.getString(HASH_COLUMN), row.getBytes(CONTENT_COLUMN)));
                }
            }
        }

        return documents;
    }

    private static StoredSummary readSummary(ResultSet row) throws SQLException {
        Instant createdAt = row.getObject(CREATED_AT_COLUMN, LocalDateTime.class).toInstant(ZoneOffset.UTC);

        return new StoredSummary(row.getString(FOLIO_COLUMN), row.getString(REQUESTER_COLUMN),
                row.getBytes(AMOUNT_COLUMN), createdAt);
    }
}
