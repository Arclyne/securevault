package mx.uv.fei.securevault.client.domain;

import java.util.regex.Pattern;
import java.text.Normalizer;


public final class Beneficiary {

    private static final Pattern VALID_FORMAT = Pattern.compile("^\\p{L}[\\p{L} .,\\-]{2,99}$");

    private final String value;

    public Beneficiary(String rawValue) {
        if (rawValue == null) {
            throw new IllegalArgumentException("Escribe el beneficiario");
        }
        String normalizedValue = Normalizer.normalize(rawValue.trim(), Normalizer.Form.NFC);
        if (!VALID_FORMAT.matcher(normalizedValue).matches()) {
            throw new IllegalArgumentException("El beneficiario tiene formato inválido");
        }
        this.value = normalizedValue;
    }

    public String getValue() {
        return value;
    }
}