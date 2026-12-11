package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;

import org.junit.jupiter.api.Test;


class DecisionTimestampTest {

    @Test
    void of_WholeSecond_KeepsThreeMillisecondDigits() {
        assertEquals("2026-12-11T17:05:00.000Z", DecisionTimestamp.of(Instant.parse("2026-12-11T17:05:00Z")));
    }

    @Test
    void of_Nanoseconds_TruncatesToMilliseconds() {
        assertEquals("2026-12-11T17:05:00.123Z",
                DecisionTimestamp.of(Instant.parse("2026-12-11T17:05:00.123987654Z")));
    }
}
