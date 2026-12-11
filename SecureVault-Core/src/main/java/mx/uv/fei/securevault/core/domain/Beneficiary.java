package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class Beneficiary {

    private static final Pattern VALID_FORMAT = Pattern.compile("^\\p{L}[\\p{L} .,\\-]{2,99}$");
    private static final String INVALID_BENEFICIARY_MESSAGE = "Beneficiary has an invalid format";

    private final String value;

    private Beneficiary(String value) {
        this.value = value;
    }

    public static Beneficiary of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_BENEFICIARY_MESSAGE);
        }

        return new Beneficiary(value);
    }

    public String getValue() {
        return value;
    }
}
