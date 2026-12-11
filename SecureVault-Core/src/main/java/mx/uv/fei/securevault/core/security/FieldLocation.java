package mx.uv.fei.securevault.core.security;


import java.nio.charset.StandardCharsets;


public final class FieldLocation {

    public static final char SEPARATOR = '\n';
    private static final String INVALID_PART_MESSAGE = "Field location parts must be non-empty and single-line";

    private final String table;
    private final String column;
    private final String rowKey;

    public FieldLocation(String table, String column, String rowKey) {
        requireValidPart(table);
        requireValidPart(column);
        requireValidPart(rowKey);
        this.table = table;
        this.column = column;
        this.rowKey = rowKey;
    }

    private static void requireValidPart(String part) {
        if (part == null || part.isEmpty() || part.indexOf(SEPARATOR) >= 0) {
            throw new IllegalArgumentException(INVALID_PART_MESSAGE);
        }
    }

    public byte[] toAssociatedData() {
        String joined = table + SEPARATOR + column + SEPARATOR + rowKey;

        return joined.getBytes(StandardCharsets.UTF_8);
    }
}
