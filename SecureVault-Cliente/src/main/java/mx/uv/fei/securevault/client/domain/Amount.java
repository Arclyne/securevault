package mx.uv.fei.securevault.client.domain;

import java.math.BigDecimal;
import java.util.regex.Pattern;
import java.math.RoundingMode;


public final class Amount {

    private static final Pattern VALID_FORMAT = Pattern.compile("^\\d{1,8}(\\.\\d{1,2})?$");

    private final BigDecimal value;

    public Amount(String rawValue) {
        if (rawValue == null || !VALID_FORMAT.matcher(rawValue).matches()) {
            throw new IllegalArgumentException("Monto en formato inválido");
        }
        BigDecimal parsedValue = new BigDecimal(rawValue);
        if (parsedValue.signum() == 0) {
            throw new IllegalArgumentException("El monto debe ser mayor a cero");
        }
        this.value = parsedValue.setScale(2, RoundingMode.UNNECESSARY);
    }

    public BigDecimal getValue() {
        return value;
    }
}