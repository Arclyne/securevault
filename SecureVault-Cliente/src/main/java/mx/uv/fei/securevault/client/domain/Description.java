package mx.uv.fei.securevault.client.domain;

import java.util.regex.Pattern;


public final class Description {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[\\p{L}\\d][\\p{L}\\d .,;:()/\\-\\n]{4,499}$");

    private final String value;

    public Description(String rawValue) {
        if (rawValue == null || !VALID_FORMAT.matcher(rawValue).matches()) {
            throw new IllegalArgumentException("La descripción tiene formato inválido");
        }
        this.value = rawValue;
    }

    public String getValue() {
        return value;
    }
}