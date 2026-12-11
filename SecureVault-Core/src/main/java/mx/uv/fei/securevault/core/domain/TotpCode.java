package mx.uv.fei.securevault.core.domain;


import java.util.regex.Pattern;


public final class TotpCode {

    public static final int LENGTH = 6;
    private static final Pattern VALID_FORMAT = Pattern.compile("^[0-9]{" + LENGTH + "}$");
    private static final String INVALID_CODE_MESSAGE = "TOTP code must have exactly " + LENGTH + " digits";

    private final String value;

    private TotpCode(String value) {
        this.value = value;
    }

    public static TotpCode of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_CODE_MESSAGE);
        }

        return new TotpCode(value);
    }

    public String getValue() {
        return value;
    }
}
