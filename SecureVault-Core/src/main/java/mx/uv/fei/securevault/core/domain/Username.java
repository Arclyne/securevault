package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class Username {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[a-z0-9._]{3,30}$");
    private static final String INVALID_USERNAME_MESSAGE = "Invalid username";

    private final String value;

    private Username(String value) {
        this.value = value;
    }

    public static Username of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_USERNAME_MESSAGE);
        }

        return new Username(value);
    }

    public String getValue() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        boolean same = this == other;
        if (!same && other instanceof Username) {
            same = value.equals(((Username) other).value);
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
