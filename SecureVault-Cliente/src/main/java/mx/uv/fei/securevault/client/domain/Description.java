package mx.uv.fei.securevault.client.domain;

import java.util.regex.Pattern;
import java.text.Normalizer;


public final class Description {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[\\p{L}\\d][\\p{L}\\d .,;:()/\\-\\n]{4,499}$");

    private final String value;

    public Description(String rawValue) {
        if (rawValue == null) {
            throw new IllegalArgumentException("Escribe la descripción");
        }
        String normalizedValue = Normalizer.normalize(rawValue.replace("\r\n", "\n").trim(), Normalizer.Form.NFC);
        if (!VALID_FORMAT.matcher(normalizedValue).matches()) {
            throw new IllegalArgumentException("La descripcion tiene formato inválido");
        }
        this.value = normalizedValue;
    }

    public String getValue() {
        return value;
    }
}