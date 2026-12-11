package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class AccessKeyId {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[A-Za-z0-9-]{3,40}$");
    private static final String INVALID_KEY_ID_MESSAGE = "Invalid Access Key ID";

    private final String value;

    private AccessKeyId(String value) {
        this.value = value;
    }

    public static AccessKeyId of(String value) throws InvalidDomainValueException {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new InvalidDomainValueException(INVALID_KEY_ID_MESSAGE);
        }

        return new AccessKeyId(value);
    }

    public String getValue() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        boolean same = this == other;
        if (!same && other instanceof AccessKeyId) {
            same = value.equals(((AccessKeyId) other).value);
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
