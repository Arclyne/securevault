package mx.uv.fei.securevault.client.domain;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;


public final class DecisionTimestamp {

    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private DecisionTimestamp() {
    }

    public static String of(Instant instant) {
        return FORMAT.format(instant);
    }
}
