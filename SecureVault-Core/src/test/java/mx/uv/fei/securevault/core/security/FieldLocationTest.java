package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


public class FieldLocationTest {

    private static final String TABLE = "ordenes";
    private static final String COLUMN = "monto_cifrado";
    private static final String ROW_KEY = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String JOINED_LOCATION = "ordenes\nmonto_cifrado\n3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String MULTILINE_PART = "ordenes\nusuarios";
    private static final String LEADING_NEWLINE_PART = "\nusuarios";

    @Test
    public void toAssociatedData_ValidParts_JoinsPartsWithSeparator() {
        FieldLocation location = new FieldLocation(TABLE, COLUMN, ROW_KEY);

        byte[] associatedData = location.toAssociatedData();

        assertArrayEquals(JOINED_LOCATION.getBytes(StandardCharsets.UTF_8), associatedData);
    }

    @Test
    public void constructor_MultilineTable_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new FieldLocation(MULTILINE_PART, COLUMN, ROW_KEY));
    }

    @Test
    public void constructor_MultilineColumn_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new FieldLocation(TABLE, MULTILINE_PART, ROW_KEY));
    }

    @Test
    public void constructor_RowKeyStartingWithNewline_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new FieldLocation(TABLE, COLUMN, LEADING_NEWLINE_PART));
    }

    @Test
    public void constructor_EmptyRowKey_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new FieldLocation(TABLE, COLUMN, ""));
    }

    @Test
    public void constructor_NullRowKey_ThrowsIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new FieldLocation(TABLE, COLUMN, null));
    }
}
