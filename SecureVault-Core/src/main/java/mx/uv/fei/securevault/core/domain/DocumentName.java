package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class DocumentName {

    private static final Pattern VALID_FORMAT = Pattern.compile(
            "^(?![. ])(?!.*[\\p{Zs}&&[^ ]])[^\\\\/:*?\"<>|\\p{C}\\p{Zl}\\p{Zp}\\u034F\\u115F\\u1160\\u3164\\uFFA0"
                    + "\\uFE00-\\uFE0F]{1,100}(?<![. ])$");
    private static final String INVALID_NAME_MESSAGE = "Document name has an invalid format";

    private final String value;

    private DocumentName(String value) {
        this.value = value;
    }

    public static DocumentName of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_NAME_MESSAGE);
        }

        return new DocumentName(value);
    }

    public String getValue() {
        return value;
    }
}
