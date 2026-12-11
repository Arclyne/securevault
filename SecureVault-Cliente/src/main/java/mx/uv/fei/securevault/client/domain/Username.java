package mx.uv.fei.securevault.client.domain;

import java.util.regex.Pattern;

public class Username {

    private static final Pattern VALID_FORMAT = Pattern.compile("^[a-z0-9._]{3,30}$");

    private static String value;

    public Username(String rawValue) {
        if (rawValue == null || !VALID_FORMAT.matcher(rawValue).matches()){
            throw new IllegalArgumentException("Usaurio con formato inválido");
        }
        this.value = rawValue;
    }

    public static String getValue() {
        return value;
    }
}
