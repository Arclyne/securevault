package mx.uv.fei.securevault.core.domain;


import java.text.Normalizer;
import java.util.Optional;
import java.util.regex.Pattern;


public final class CanonicalText {

    public static final int MAX_RAW_LENGTH = 1500;
    private static final Pattern EXCLUDED_LETTER = Pattern.compile(
            "[\\p{Lm}\\u01C0-\\u01C3\\u115F\\u1160\\u3164\\uFB00-\\uFB4F\\uFF00-\\uFFEF]");

    private CanonicalText() {
    }

    public static Optional<String> of(String value) {
        Optional<String> canonical = Optional.empty();
        if (value != null && value.length() <= MAX_RAW_LENGTH) {
            String normalized = normalize(value);
            if (!EXCLUDED_LETTER.matcher(normalized).find()) {
                canonical = Optional.of(normalized);
            }
        }

        return canonical;
    }

    public static String normalize(String value) {
        return Normalizer.normalize(value, Normalizer.Form.NFC);
    }
}
