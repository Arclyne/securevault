package mx.uv.fei.securevault.core.audit;


import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.TimeZone;
import java.util.stream.Stream;

import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class AuditLogRepository {

    private static final String SQL_FIND_LATEST_ENTRY =
            "SELECT id, fecha, usuario, ip_origen, accion, resultado, detalle, hash_anterior, hash_actual "
                    + "FROM bitacora_seguridad ORDER BY id DESC LIMIT 1";
    private static final String SQL_INSERT_ENTRY =
            "INSERT INTO bitacora_seguridad (fecha, usuario, ip_origen, accion, resultado, detalle, hash_anterior, "
                    + "hash_actual) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String SQL_FIND_ALL_ENTRIES =
            "SELECT id, fecha, usuario, ip_origen, accion, resultado, detalle, hash_anterior, hash_actual "
                    + "FROM bitacora_seguridad ORDER BY id";
    private static final String SQL_FIND_LATEST_ENTRIES =
            "SELECT id, fecha, usuario, ip_origen, accion, resultado, detalle, hash_anterior, hash_actual "
                    + "FROM bitacora_seguridad ORDER BY id DESC LIMIT ?";
    private static final int LIMIT_PARAMETER = 1;
    private static final String UTC_ZONE = "UTC";
    private static final int TIMESTAMP_PARAMETER = 1;
    private static final int USER_PARAMETER = 2;
    private static final int SOURCE_IP_PARAMETER = 3;
    private static final int ACTION_PARAMETER = 4;
    private static final int RESULT_PARAMETER = 5;
    private static final int DETAIL_PARAMETER = 6;
    private static final int PREVIOUS_HASH_PARAMETER = 7;
    private static final int CURRENT_HASH_PARAMETER = 8;
    private static final String ID_COLUMN = "id";
    private static final String TIMESTAMP_COLUMN = "fecha";
    private static final String USER_COLUMN = "usuario";
    private static final String SOURCE_IP_COLUMN = "ip_origen";
    private static final String ACTION_COLUMN = "accion";
    private static final String RESULT_COLUMN = "resultado";
    private static final String DETAIL_COLUMN = "detalle";
    private static final String PREVIOUS_HASH_COLUMN = "hash_anterior";
    private static final String CURRENT_HASH_COLUMN = "hash_actual";

    private static final Logger log = LoggerFactory.getLogger(AuditLogRepository.class);
    private static final String UNREADABLE_ROW_LOG = "Audit log row {} could not be read: {}";

    private final DatabaseConnectionFactory connectionFactory;

    public AuditLogRepository(DatabaseConnectionFactory connectionFactory) {
        this.connectionFactory = connectionFactory;
    }

    Connection openConnection() throws SQLException {
        return connectionFactory.open();
    }

    public Optional<AuditLogRecord> findLatestRecord() throws SQLException {
        Optional<AuditLogRecord> latestRecord;
        try (Connection connection = connectionFactory.open()) {
            latestRecord = findLatestRecord(connection);
        }

        return latestRecord;
    }

    Optional<AuditLogRecord> findLatestRecord(Connection connection) throws SQLException {
        Optional<AuditLogRecord> latestRecord = Optional.empty();
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_LATEST_ENTRY);
             ResultSet rows = statement.executeQuery()) {
            if (rows.next()) {
                latestRecord = Optional.of(readRecord(rows));
            }
        }

        return latestRecord;
    }

    void insert(Connection connection, ChainLink link) throws SQLException {
        AuditLogEntry entry = link.getEntry();
        try (PreparedStatement statement = connection.prepareStatement(SQL_INSERT_ENTRY)) {
            statement.setTimestamp(TIMESTAMP_PARAMETER, Timestamp.from(entry.getTimestamp()), utcCalendar());
            bindUser(statement, entry.getUser());
            statement.setString(SOURCE_IP_PARAMETER, entry.getSourceIp());
            statement.setString(ACTION_PARAMETER, entry.getAction());
            statement.setString(RESULT_PARAMETER, entry.getResult());
            statement.setString(DETAIL_PARAMETER, entry.getDetail());
            statement.setString(PREVIOUS_HASH_PARAMETER, link.getPreviousHash());
            statement.setString(CURRENT_HASH_PARAMETER, link.getCurrentHash());
            statement.executeUpdate();
        }
    }

    public List<AuditLogRecord> findAll() throws SQLException {
        List<AuditLogRecord> records = new ArrayList<>();
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_FIND_ALL_ENTRIES);
             ResultSet rows = statement.executeQuery()) {
            while (rows.next()) {
                records.add(readRecord(rows));
            }
        }

        return records;
    }

    public List<AuditLogRecord> findLatest(int limit) throws SQLException {
        List<AuditLogRecord> records = new ArrayList<>();
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_FIND_LATEST_ENTRIES)) {
            statement.setInt(LIMIT_PARAMETER, limit);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    records.add(readRecord(rows));
                }
            }
        }

        return records;
    }

    private void bindUser(PreparedStatement statement, Optional<String> user) throws SQLException {
        if (user.isPresent()) {
            statement.setString(USER_PARAMETER, user.get());
        } else {
            statement.setNull(USER_PARAMETER, Types.VARCHAR);
        }
    }

    private AuditLogRecord readRecord(ResultSet rows) throws SQLException {
        long id = rows.getLong(ID_COLUMN);
        String previousHash = rows.getString(PREVIOUS_HASH_COLUMN);
        String currentHash = rows.getString(CURRENT_HASH_COLUMN);
        Optional<AuditLogEntry> entry;
        try {
            entry = readEntry(rows);
        } catch (SQLException e) {
            log.warn(UNREADABLE_ROW_LOG, id, e.getMessage());
            entry = Optional.empty();
        }
        AuditLogRecord record = AuditLogRecord.unreadable(id, previousHash, currentHash);
        if (entry.isPresent() && previousHash != null && currentHash != null) {
            record = new AuditLogRecord(id, entry.get(), previousHash, currentHash);
        }

        return record;
    }

    private Optional<AuditLogEntry> readEntry(ResultSet rows) throws SQLException {
        Timestamp timestamp = rows.getTimestamp(TIMESTAMP_COLUMN, utcCalendar());
        String sourceIp = rows.getString(SOURCE_IP_COLUMN);
        String action = rows.getString(ACTION_COLUMN);
        String result = rows.getString(RESULT_COLUMN);
        String detail = rows.getString(DETAIL_COLUMN);
        Optional<AuditLogEntry> entry = Optional.empty();
        if (Stream.of(timestamp, sourceIp, action, result, detail).allMatch(Objects::nonNull)) {
            entry = Optional.of(new AuditLogEntry(timestamp.toInstant(),
                    Optional.ofNullable(rows.getString(USER_COLUMN)), sourceIp, action, result, detail));
        }

        return entry;
    }

    private Calendar utcCalendar() {
        return Calendar.getInstance(TimeZone.getTimeZone(UTC_ZONE));
    }
}
