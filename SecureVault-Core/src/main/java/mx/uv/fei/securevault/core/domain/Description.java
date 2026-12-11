package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class Description {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[\\p{L}\\d][\\p{L}\\d .,;:()/\\-\\n]{4,499}$");
    private static final String INVALID_DESCRIPTION_MESSAGE = "Description has an invalid format";
    private static final String WINDOWS_LINE_BREAK = "\r\n";
    private static final String LINE_BREAK = "\n";

    private final String value;

    private Description(String value) {
        this.value = value;
    }

    public static Description of(String value) {
        if (value == null) {
            throw new IllegalArgumentException(INVALID_DESCRIPTION_MESSAGE);
        }
        String canonical = CanonicalText.of(value.replace(WINDOWS_LINE_BREAK, LINE_BREAK))
                .filter(text -> VALID_FORMAT.matcher(text).matches())
                .orElseThrow(() -> new IllegalArgumentException(INVALID_DESCRIPTION_MESSAGE));

        return new Description(canonical);
    }

    public String getValue() {
        return value;
    }
}
