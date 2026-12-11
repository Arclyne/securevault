package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class Folio {

    private static final Pattern VALID_FORMAT =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final String INVALID_FOLIO_MESSAGE = "Folio must be a lowercase UUID";

    private final String value;

    private Folio(String value) {
        this.value = value;
    }

    public static Folio of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_FOLIO_MESSAGE);
        }

        return new Folio(value);
    }

    public String getValue() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        boolean same = this == other;
        if (!same && other instanceof Folio) {
            same = value.equals(((Folio) other).value);
        }

        return same;
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    @Override
    public String toString() {
        return value;
    }
}
