package mx.uv.fei.securevault.core.domain;


public final class DocumentIndex {

    public static final int FIRST = 1;
    public static final int MAX_DOCUMENTS = 3;
    private static final String OUT_OF_RANGE_MESSAGE =
            "Document index must be between " + FIRST + " and " + MAX_DOCUMENTS;

    private final int value;

    private DocumentIndex(int value) {
        this.value = value;
    }

    public static DocumentIndex of(int value) {
        if (value < FIRST || value > MAX_DOCUMENTS) {
            throw new IllegalArgumentException(OUT_OF_RANGE_MESSAGE);
        }

        return new DocumentIndex(value);
    }

    public int getValue() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        boolean same = this == other;
        if (!same && other instanceof DocumentIndex) {
            same = value == ((DocumentIndex) other).value;
        }

        return same;
    }

    @Override
    public int hashCode() {
        return Integer.hashCode(value);
    }

    @Override
    public String toString() {
        return String.valueOf(value);
    }
}
