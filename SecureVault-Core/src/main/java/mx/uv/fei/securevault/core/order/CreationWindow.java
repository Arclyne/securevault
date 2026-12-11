package mx.uv.fei.securevault.core.order;


import java.time.Clock;
import java.time.Duration;

import mx.uv.fei.securevault.core.domain.OrderTimestamp;


public final class CreationWindow {

    private static final long TOLERANCE_MINUTES = 5L;
    public static final Duration DEFAULT_TOLERANCE = Duration.ofMinutes(TOLERANCE_MINUTES);

    private final Clock clock;
    private final Duration tolerance;

    public CreationWindow(Clock clock, Duration tolerance) {
        this.clock = clock;
        this.tolerance = tolerance;
    }

    public boolean admits(OrderTimestamp createdAt) {
        Duration offset = Duration.between(createdAt.getInstant(), clock.instant()).abs();

        return offset.compareTo(tolerance) <= 0;
    }
}
