package mx.uv.fei.securevault.client.controller;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;


final class TimestampText {

    private static final DateTimeFormatter LOCAL_FORMAT = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss");

    private TimestampText() {
    }

    static String localOf(String utcTimestamp) {
        String text;
        try {
            text = LOCAL_FORMAT.format(Instant.parse(utcTimestamp).atZone(ZoneId.systemDefault()));
        } catch (DateTimeParseException e) {
            text = utcTimestamp;
        }

        return text;
    }
}
