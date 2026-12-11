package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;


public class OrderTimestampTest {

    private static final String VALID = "2026-12-11T17:00:00.123Z";
    private static final Instant VALID_INSTANT = Instant.parse("2026-12-11T17:00:00.123Z");
    private static final String LEAP_DAY = "2028-02-29T00:00:00.000Z";
    private static final Instant SUB_MILLISECOND_INSTANT = Instant.parse("2026-12-11T17:00:00.123456Z");
    private static final Instant BEFORE_YEAR_THOUSAND = Instant.parse("0999-12-31T23:59:59Z");

    @Test
    public void of_UtcWithMilliseconds_KeepsValue() {
        assertEquals(VALID, OrderTimestamp.of(VALID).getValue());
    }

    @Test
    public void of_UtcWithMilliseconds_ReadsInstant() {
        assertEquals(VALID_INSTANT, OrderTimestamp.of(VALID).getInstant());
    }

    @Test
    public void at_InstantWithMilliseconds_FormatsUtcValue() {
        assertEquals(VALID, OrderTimestamp.at(VALID_INSTANT).getValue());
    }

    @Test
    public void at_InstantWithMilliseconds_KeepsInstant() {
        assertEquals(VALID_INSTANT, OrderTimestamp.at(VALID_INSTANT).getInstant());
    }

    @Test
    public void at_SubMillisecondInstant_TruncatesToMilliseconds() {
        assertEquals(VALID, OrderTimestamp.at(SUB_MILLISECOND_INSTANT).getValue());
    }

    @Test
    public void at_InstantBeforeYearThousand_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.at(BEFORE_YEAR_THOUSAND));
    }

    @Test
    public void toString_Timestamp_ReturnsValue() {
        assertEquals(VALID, OrderTimestamp.of(VALID).toString());
    }

    @Test
    public void of_LeapDay_KeepsValue() {
        assertEquals(LEAP_DAY, OrderTimestamp.of(LEAP_DAY).getValue());
    }

    @Test
    public void of_NonLeapFebruary29_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2027-02-29T00:00:00.000Z"));
    }

    @Test
    public void of_February30_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2028-02-30T00:00:00.000Z"));
    }

    @Test
    public void of_Hour24_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11T24:00:00.000Z"));
    }

    @Test
    public void of_Second60_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11T23:59:60.000Z"));
    }

    @Test
    public void of_WithoutMilliseconds_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11T17:00:00Z"));
    }

    @Test
    public void of_Microseconds_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11T17:00:00.000000Z"));
    }

    @Test
    public void of_Offset_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11T17:00:00.000+00:00"));
    }

    @Test
    public void of_LowercaseZone_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11T17:00:00.000z"));
    }

    @Test
    public void of_SpaceSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("2026-12-11 17:00:00.000Z"));
    }

    @Test
    public void of_YearBeforeOneThousand_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of("0999-12-11T17:00:00.000Z"));
    }

    @Test
    public void of_TrailingNewline_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of(VALID + "\n"));
    }

    @Test
    public void of_Null_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> OrderTimestamp.of(null));
    }
}
