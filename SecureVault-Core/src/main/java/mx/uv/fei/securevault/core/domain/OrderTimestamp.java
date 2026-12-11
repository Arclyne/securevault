package mx.uv.fei.securevault.core.domain;


import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.regex.Pattern;


public final class OrderTimestamp {

    private static final Pattern VALID_FORMAT =
            Pattern.compile("^[1-9]\\d{3}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$");
    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withResolverStyle(ResolverStyle.STRICT);
    private static final String INVALID_TIMESTAMP_MESSAGE = "Timestamp must be a UTC date and time with milliseconds";

    private final String value;
    private final Instant instant;

    private OrderTimestamp(String value, Instant instant) {
        this.value = value;
        this.instant = instant;
    }

    public static OrderTimestamp of(String value) {
        if (value == null || !VALID_FORMAT.matcher(value).matches()) {
            throw new IllegalArgumentException(INVALID_TIMESTAMP_MESSAGE);
        }
        LocalDateTime dateTime;
        try {
            dateTime = LocalDateTime.parse(value, FORMAT);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(INVALID_TIMESTAMP_MESSAGE, e);
        }

        return new OrderTimestamp(value, dateTime.toInstant(ZoneOffset.UTC));
    }

    public static OrderTimestamp at(Instant instant) {
        return of(FORMAT.format(LocalDateTime.ofInstant(instant, ZoneOffset.UTC)));
    }

    public String getValue() {
        return value;
    }

    public Instant getInstant() {
        return instant;
    }

    @Override
    public String toString() {
        return value;
    }
}
