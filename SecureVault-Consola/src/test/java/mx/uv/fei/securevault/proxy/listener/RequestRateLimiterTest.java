package mx.uv.fei.securevault.proxy.listener;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import mx.uv.fei.securevault.proxy.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


class RequestRateLimiterTest {

    private static final long START_SECONDS = 1_800_000_000L;
    private static final int REQUESTS_PER_SECOND = 2;
    private static final int BURST = 3;
    private static final long HALF_SECOND_MILLIS = 500L;
    private static final long ONE_SECOND_MILLIS = 1000L;
    private static final String CLIENT_IP = "192.168.1.40";
    private static final String OTHER_CLIENT_IP = "192.168.1.41";
    private static final String IP_PREFIX = "10.0.";
    private static final int IP_OCTET_RANGE = 256;

    private MutableClock clock;
    private RequestRateLimiter limiter;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(START_SECONDS);
        limiter = new RequestRateLimiter(clock, REQUESTS_PER_SECOND, BURST);
    }

    @Test
    void tryAcquire_WithinBurst_ReturnsTrue() {
        spend(CLIENT_IP, BURST - 1);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void tryAcquire_BurstExhausted_ReturnsFalse() {
        spend(CLIENT_IP, BURST);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertFalse(allowed);
    }

    @Test
    void tryAcquire_AfterRefill_ReturnsTrue() {
        spend(CLIENT_IP, BURST);
        clock.advanceMillis(HALF_SECOND_MILLIS);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void tryAcquire_RefillBelowOneToken_ReturnsFalse() {
        spend(CLIENT_IP, BURST);
        clock.advanceMillis(HALF_SECOND_MILLIS - 1);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertFalse(allowed);
    }

    @Test
    void tryAcquire_OtherClientExhausted_ReturnsTrue() {
        spend(OTHER_CLIENT_IP, BURST);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void tryAcquire_ClockMovesBack_DoesNotRefill() {
        spend(CLIENT_IP, BURST);
        clock.advanceMillis(-ONE_SECOND_MILLIS);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertFalse(allowed);
    }

    @Test
    void tryAcquire_ClockMovesBack_KeepsRemainingTokens() {
        spend(CLIENT_IP, BURST - 1);
        clock.advanceMillis(-ONE_SECOND_MILLIS);

        boolean allowed = limiter.tryAcquire(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void tryAcquire_ManyIdleClients_PrunesFullBuckets() {
        for (int index = 0; index < RequestRateLimiter.PRUNE_THRESHOLD; index++) {
            limiter.tryAcquire(IP_PREFIX + index / IP_OCTET_RANGE + "." + index % IP_OCTET_RANGE);
        }
        clock.advanceMillis(ONE_SECOND_MILLIS * BURST);

        limiter.tryAcquire(CLIENT_IP);

        assertEquals(1, limiter.trackedClients());
    }

    private void spend(String clientIp, int requests) {
        for (int index = 0; index < requests; index++) {
            limiter.tryAcquire(clientIp);
        }
    }
}
