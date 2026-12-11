package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import org.junit.jupiter.api.Test;


public class CreationWindowTest {

    private static final OrderTimestamp CREATED_AT = OrderTimestamp.of(TestOrders.CREATED_AT);
    private static final Duration ONE_MILLISECOND = Duration.ofMillis(1);
    private static final Duration SIX_MINUTES = Duration.ofMinutes(6);

    private static CreationWindow windowAt(Instant now) {
        return new CreationWindow(Clock.fixed(now, ZoneOffset.UTC), CreationWindow.DEFAULT_TOLERANCE);
    }

    @Test
    public void admits_SameInstant_ReturnsTrue() {
        assertTrue(windowAt(CREATED_AT.getInstant()).admits(CREATED_AT));
    }

    @Test
    public void admits_ToleranceAfterCreation_ReturnsTrue() {
        assertTrue(windowAt(CREATED_AT.getInstant().plus(CreationWindow.DEFAULT_TOLERANCE)).admits(CREATED_AT));
    }

    @Test
    public void admits_JustBeyondToleranceAfterCreation_ReturnsFalse() {
        Instant now = CREATED_AT.getInstant().plus(CreationWindow.DEFAULT_TOLERANCE).plus(ONE_MILLISECOND);

        assertFalse(windowAt(now).admits(CREATED_AT));
    }

    @Test
    public void admits_SixMinutesAfterCreation_ReturnsFalse() {
        assertFalse(windowAt(CREATED_AT.getInstant().plus(SIX_MINUTES)).admits(CREATED_AT));
    }

    @Test
    public void admits_ToleranceBeforeCreation_ReturnsTrue() {
        assertTrue(windowAt(CREATED_AT.getInstant().minus(CreationWindow.DEFAULT_TOLERANCE)).admits(CREATED_AT));
    }

    @Test
    public void admits_JustBeyondToleranceBeforeCreation_ReturnsFalse() {
        Instant now = CREATED_AT.getInstant().minus(CreationWindow.DEFAULT_TOLERANCE).minus(ONE_MILLISECOND);

        assertFalse(windowAt(now).admits(CREATED_AT));
    }
}
