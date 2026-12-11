package mx.uv.fei.securevault.core.domain;


import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Pattern;


public final class Amount {

    public static final int DECIMAL_PLACES = 2;
    private static final Pattern VALID_FORMAT = Pattern.compile("^\\d{1,8}(\\.\\d{1,2})?$");
    private static final String INVALID_AMOUNT_MESSAGE = "Amount has an invalid format";
    private static final String NOT_POSITIVE_MESSAGE = "Amount must be greater than zero";

    private final String value;

    private Amount(String value) {
        this.value = value;
    }

    public static Amount of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_AMOUNT_MESSAGE);
        }
        BigDecimal number = new BigDecimal(value);
        if (number.signum() == 0) {
            throw new IllegalArgumentException(NOT_POSITIVE_MESSAGE);
        }

        return new Amount(number.setScale(DECIMAL_PLACES, RoundingMode.UNNECESSARY).toPlainString());
    }

    public String getValue() {
        return value;
    }
}
