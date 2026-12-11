package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderSchemaDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD is not set: skipping the MySQL test";
    private static final String NO_ROW_MESSAGE = "Expected a result row";
    private static final String SEEDED_USER = "operador1";
    private static final String SQL_FIND_USER_ID = "SELECT id FROM usuarios WHERE usuario = ?";
    private static final String SQL_INSERT_ORDER = "INSERT INTO ordenes (folio, solicitante_id, monto_cifrado, "
            + "beneficiario_cifrado, descripcion_cifrada, firma_solicitante, fecha_creacion) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?)";
    private static final String SQL_INSERT_DOCUMENT = "INSERT INTO orden_documentos (orden_id, indice, "
            + "nombre_cifrado, hash, contenido_cifrado) VALUES (?, ?, ?, ?, ?)";
    private static final String SQL_COUNT_DOCUMENTS = "SELECT COUNT(*) FROM orden_documentos WHERE orden_id = ?";
    private static final String SQL_DELETE_DOCUMENTS = "DELETE FROM orden_documentos WHERE orden_id = ?";
    private static final String SQL_UPDATE_DOCUMENT_HASH = "UPDATE orden_documentos SET hash = ? WHERE orden_id = ?";
    private static final String SQL_UPDATE_ORDER_FOLIO = "UPDATE ordenes SET folio = ? WHERE id = ?";
    private static final int USERNAME_PARAMETER = 1;
    private static final int FOLIO_PARAMETER = 1;
    private static final int REQUESTER_PARAMETER = 2;
    private static final int AMOUNT_PARAMETER = 3;
    private static final int BENEFICIARY_PARAMETER = 4;
    private static final int DESCRIPTION_PARAMETER = 5;
    private static final int SIGNATURE_PARAMETER = 6;
    private static final int CREATED_AT_PARAMETER = 7;
    private static final int ORDER_ID_PARAMETER = 1;
    private static final int INDEX_PARAMETER = 2;
    private static final int NAME_PARAMETER = 3;
    private static final int HASH_PARAMETER = 4;
    private static final int CONTENT_PARAMETER = 5;
    private static final int NEW_VALUE_PARAMETER = 1;
    private static final int UPDATED_ID_PARAMETER = 2;
    private static final int FIRST_COLUMN = 1;
    private static final int CHECK_VIOLATED_ERROR = 3819;
    private static final int DUPLICATE_KEY_ERROR = 1062;
    private static final int TABLE_DENIED_ERROR = 1142;
    private static final int COLUMN_DENIED_ERROR = 1143;
    private static final int MISSING_PARENT_ERROR = 1452;
    private static final int DATA_TOO_LONG_ERROR = 1406;
    private static final int ZERO = 0;
    private static final int FIRST = 1;
    private static final int SECOND = 2;
    private static final int THIRD = 3;
    private static final int FOURTH = 4;
    private static final int ONE_DOCUMENT = 1;
    private static final int STORED_DOCUMENTS = 3;
    private static final int GCM_OVERHEAD_BYTES = 28;
    private static final int MAX_NAME_CHARACTERS = 100;
    private static final int MAX_UTF8_BYTES_PER_CHARACTER = 4;
    private static final int LONGEST_SEALED_NAME_BYTES =
            MAX_NAME_CHARACTERS * MAX_UTF8_BYTES_PER_CHARACTER + GCM_OVERHEAD_BYTES;
    private static final int OVERSIZED_SEALED_NAME_BYTES = 513;
    private static final int BYTES_PER_MEBIBYTE = 1024 * 1024;
    private static final int MAX_DOCUMENT_MEBIBYTES = 2;
    private static final int LARGEST_SEALED_CONTENT_BYTES =
            MAX_DOCUMENT_MEBIBYTES * BYTES_PER_MEBIBYTE + GCM_OVERHEAD_BYTES;
    private static final long UNKNOWN_ORDER_ID = Long.MAX_VALUE;
    private static final String HASH = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    private static final String FOLIO_WITHOUT_HYPHENS = "3f2b8c1e5a7d4e2f9b1c0d6e8f4a2c71";
    private static final byte[] SEALED_VALUE = {1, 2, 3, 4};
    private static final Instant CREATED_AT = Instant.parse("2026-12-11T17:00:00Z");

    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;
    private long orderId;

    @BeforeEach
    public void createOrder() throws Exception {
        String password = System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
        orderId = insertOrder(UUID.randomUUID().toString());
    }

    @AfterEach
    public void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void insertDocument_ThreeIndexes_StoresThree() throws Exception {
        insertDocument(DocumentRow.of(orderId, FIRST));
        insertDocument(DocumentRow.of(orderId, SECOND));
        insertDocument(DocumentRow.of(orderId, THIRD));

        assertEquals(STORED_DOCUMENTS, countDocuments());
    }

    @Test
    public void insertDocument_FourthIndex_IsRejectedByCheck() {
        assertEquals(CHECK_VIOLATED_ERROR, errorCodeOf(() -> insertDocument(DocumentRow.of(orderId, FOURTH))));
    }

    @Test
    public void insertDocument_IndexZero_IsRejectedByCheck() {
        assertEquals(CHECK_VIOLATED_ERROR, errorCodeOf(() -> insertDocument(DocumentRow.of(orderId, ZERO))));
    }

    @Test
    public void insertDocument_RepeatedIndex_IsRejectedAsDuplicate() throws Exception {
        insertDocument(DocumentRow.of(orderId, FIRST));

        assertEquals(DUPLICATE_KEY_ERROR, errorCodeOf(() -> insertDocument(DocumentRow.of(orderId, FIRST))));
    }

    @Test
    public void insertDocument_UnknownOrder_IsRejectedByForeignKey() {
        assertEquals(MISSING_PARENT_ERROR,
                errorCodeOf(() -> insertDocument(DocumentRow.of(UNKNOWN_ORDER_ID, FIRST))));
    }

    @Test
    public void insertDocument_UppercaseHash_IsRejectedByCheck() {
        DocumentRow row = DocumentRow.of(orderId, FIRST).withHash(HASH.toUpperCase(Locale.ROOT));

        assertEquals(CHECK_VIOLATED_ERROR, errorCodeOf(() -> insertDocument(row)));
    }

    @Test
    public void insertDocument_LongestSealedName_IsStored() throws Exception {
        insertDocument(DocumentRow.of(orderId, FIRST).withName(new byte[LONGEST_SEALED_NAME_BYTES]));

        assertEquals(ONE_DOCUMENT, countDocuments());
    }

    @Test
    public void insertDocument_SealedNameOverColumnSize_IsRejected() {
        DocumentRow row = DocumentRow.of(orderId, FIRST).withName(new byte[OVERSIZED_SEALED_NAME_BYTES]);

        assertEquals(DATA_TOO_LONG_ERROR, errorCodeOf(() -> insertDocument(row)));
    }

    @Test
    public void insertDocument_LargestSealedContent_IsStored() throws Exception {
        insertDocument(DocumentRow.of(orderId, FIRST).withContent(new byte[LARGEST_SEALED_CONTENT_BYTES]));

        assertEquals(ONE_DOCUMENT, countDocuments());
    }

    @Test
    public void insertOrder_UppercaseFolio_IsRejectedByCheck() {
        String folio = UUID.randomUUID().toString().toUpperCase(Locale.ROOT);

        assertEquals(CHECK_VIOLATED_ERROR, errorCodeOf(() -> insertOrder(folio)));
    }

    @Test
    public void insertOrder_FolioWithoutHyphens_IsRejectedByCheck() {
        assertEquals(CHECK_VIOLATED_ERROR, errorCodeOf(() -> insertOrder(FOLIO_WITHOUT_HYPHENS)));
    }

    @Test
    public void deleteDocuments_ApplicationUser_IsDenied() {
        assertEquals(TABLE_DENIED_ERROR, errorCodeOf(this::deleteDocuments));
    }

    @Test
    public void updateDocument_ApplicationUser_IsDenied() {
        assertEquals(TABLE_DENIED_ERROR, errorCodeOf(() -> updateById(SQL_UPDATE_DOCUMENT_HASH, HASH)));
    }

    @Test
    public void updateOrderFolio_ApplicationUser_IsDenied() {
        assertEquals(COLUMN_DENIED_ERROR,
                errorCodeOf(() -> updateById(SQL_UPDATE_ORDER_FOLIO, UUID.randomUUID().toString())));
    }

    private long insertOrder(String folio) throws SQLException {
        long id;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_INSERT_ORDER,
                     Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(FOLIO_PARAMETER, folio);
            statement.setLong(REQUESTER_PARAMETER, seededUserId(connection));
            statement.setBytes(AMOUNT_PARAMETER, SEALED_VALUE);
            statement.setBytes(BENEFICIARY_PARAMETER, SEALED_VALUE);
            statement.setBytes(DESCRIPTION_PARAMETER, SEALED_VALUE);
            statement.setBytes(SIGNATURE_PARAMETER, SEALED_VALUE);
            statement.setTimestamp(CREATED_AT_PARAMETER, Timestamp.from(CREATED_AT));
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                requireRow(keys);
                id = keys.getLong(FIRST_COLUMN);
            }
        }

        return id;
    }

    private long seededUserId(Connection connection) throws SQLException {
        long id;
        try (PreparedStatement statement = connection.prepareStatement(SQL_FIND_USER_ID)) {
            statement.setString(USERNAME_PARAMETER, SEEDED_USER);
            try (ResultSet result = statement.executeQuery()) {
                requireRow(result);
                id = result.getLong(FIRST_COLUMN);
            }
        }

        return id;
    }

    private void insertDocument(DocumentRow row) throws SQLException {
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_INSERT_DOCUMENT)) {
            statement.setLong(ORDER_ID_PARAMETER, row.orderId);
            statement.setInt(INDEX_PARAMETER, row.index);
            statement.setBytes(NAME_PARAMETER, row.name);
            statement.setString(HASH_PARAMETER, row.hash);
            statement.setBytes(CONTENT_PARAMETER, row.content);
            statement.executeUpdate();
        }
    }

    private int countDocuments() throws SQLException {
        int count;
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_COUNT_DOCUMENTS)) {
            statement.setLong(ORDER_ID_PARAMETER, orderId);
            try (ResultSet result = statement.executeQuery()) {
                requireRow(result);
                count = result.getInt(FIRST_COLUMN);
            }
        }

        return count;
    }

    private void deleteDocuments() throws SQLException {
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_DELETE_DOCUMENTS)) {
            statement.setLong(ORDER_ID_PARAMETER, orderId);
            statement.executeUpdate();
        }
    }

    private void updateById(String sql, String newValue) throws SQLException {
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(NEW_VALUE_PARAMETER, newValue);
            statement.setLong(UPDATED_ID_PARAMETER, orderId);
            statement.executeUpdate();
        }
    }

    private static void requireRow(ResultSet result) throws SQLException {
        if (!result.next()) {
            throw new IllegalStateException(NO_ROW_MESSAGE);
        }
    }

    private static int errorCodeOf(DatabaseAction action) {
        SQLException failure = assertThrows(SQLException.class, action::run);

        return failure.getErrorCode();
    }

    @FunctionalInterface
    private interface DatabaseAction {

        void run() throws SQLException;
    }

    private static final class DocumentRow {

        private final long orderId;
        private final int index;
        private final String hash;
        private final byte[] name;
        private final byte[] content;

        private DocumentRow(long orderId, int index, String hash, byte[] name, byte[] content) {
            this.orderId = orderId;
            this.index = index;
            this.hash = hash;
            this.name = name;
            this.content = content;
        }

        static DocumentRow of(long orderId, int index) {
            return new DocumentRow(orderId, index, HASH, SEALED_VALUE, SEALED_VALUE);
        }

        DocumentRow withHash(String newHash) {
            return new DocumentRow(orderId, index, newHash, name, content);
        }

        DocumentRow withName(byte[] newName) {
            return new DocumentRow(orderId, index, hash, newName, content);
        }

        DocumentRow withContent(byte[] newContent) {
            return new DocumentRow(orderId, index, hash, name, newContent);
        }
    }
}
