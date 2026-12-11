package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class Description {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[\\p{L}\\d][\\p{L}\\d .,;:()/\\-\\n]{4,499}$");
    private static final String INVALID_DESCRIPTION_MESSAGE = "Description has an invalid format";

    private final String value;

    private Description(String value) {
        this.value = value;
    }

    public static Description of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_DESCRIPTION_MESSAGE);
        }

        return new Description(value);
    }

    public String getValue() {
        return value;
    }
}
