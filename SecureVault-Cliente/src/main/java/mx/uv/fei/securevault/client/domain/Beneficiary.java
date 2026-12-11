package mx.uv.fei.securevault.client.domain;

import java.util.regex.Pattern;


public final class Beneficiary {

    private static final Pattern VALID_FORMAT = Pattern.compile("^\\p{L}[\\p{L} .,\\-]{2,99}$");

    private final String value;

    public Beneficiary(String rawValue) {
        if (rawValue == null || !VALID_FORMAT.matcher(rawValue).matches()) {
            throw new IllegalArgumentException("El beneficiario tiene formato inválido");
        }
        this.value = rawValue;
    }

    public String getValue() {
        return value;
    }
}