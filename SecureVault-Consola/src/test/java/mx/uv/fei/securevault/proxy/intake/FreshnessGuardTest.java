package mx.uv.fei.securevault.proxy.intake;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.UUID;

import mx.uv.fei.securevault.channel.ChannelMessage;
import mx.uv.fei.securevault.proxy.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


class FreshnessGuardTest {

    private static final long NOW_SECONDS = 1_800_000_000L;
    private static final int MAX_SKEW_SECONDS = 120;
    private static final int CAPACITY = 2;
    private static final String BODY = "{\"action\":\"PING\"}";
    private static final String NON_UUID_NONCE = "abcdefghijklmnop";

    private MutableClock clock;
    private FreshnessGuard guard;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(NOW_SECONDS);
        guard = new FreshnessGuard(clock, MAX_SKEW_SECONDS, CAPACITY);
    }

    @Test
    void check_NewMessage_ReturnsFresh() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS, newNonce()));

        assertEquals(FreshnessVerdict.FRESH, verdict);
    }

    @Test
    void check_SameNonceTwice_ReturnsReplayed() {
        ChannelMessage message = message(NOW_SECONDS, newNonce());
        guard.check(message);

        FreshnessVerdict verdict = guard.check(message);

        assertEquals(FreshnessVerdict.REPLAYED, verdict);
    }

    @Test
    void check_UppercaseNonce_ReturnsMalformedNonce() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS, newNonce().toUpperCase()));

        assertEquals(FreshnessVerdict.MALFORMED_NONCE, verdict);
    }

    @Test
    void check_NonceNotUuid_ReturnsMalformedNonce() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS, NON_UUID_NONCE));

        assertEquals(FreshnessVerdict.MALFORMED_NONCE, verdict);
    }

    @Test
    void check_TimestampExactlySkewInPast_ReturnsFresh() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS - MAX_SKEW_SECONDS, newNonce()));

        assertEquals(FreshnessVerdict.FRESH, verdict);
    }

    @Test
    void check_TimestampOneSecondBeyondPastSkew_ReturnsClockSkew() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS - MAX_SKEW_SECONDS - 1, newNonce()));

        assertEquals(FreshnessVerdict.CLOCK_SKEW, verdict);
    }

    @Test
    void check_TimestampAtFutureEdge_ReturnsFresh() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS + MAX_SKEW_SECONDS, newNonce()));

        assertEquals(FreshnessVerdict.FRESH, verdict);
    }

    @Test
    void check_TimestampBeyondFutureEdge_ReturnsClockSkew() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS + MAX_SKEW_SECONDS + 1, newNonce()));

        assertEquals(FreshnessVerdict.CLOCK_SKEW, verdict);
    }

    @Test
    void check_CacheAtCapacity_ReturnsCacheFull() {
        guard.check(message(NOW_SECONDS, newNonce()));
        guard.check(message(NOW_SECONDS, newNonce()));

        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS, newNonce()));

        assertEquals(FreshnessVerdict.CACHE_FULL, verdict);
    }

    @Test
    void check_CacheFullThenNoncesExpire_ReturnsFresh() {
        guard.check(message(NOW_SECONDS, newNonce()));
        guard.check(message(NOW_SECONDS, newNonce()));
        clock.advanceSeconds(MAX_SKEW_SECONDS + 1);

        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS + MAX_SKEW_SECONDS + 1, newNonce()));

        assertEquals(FreshnessVerdict.FRESH, verdict);
    }

    @Test
    void check_ReplayAtLastSecondOfWindow_ReturnsReplayed() {
        ChannelMessage message = message(NOW_SECONDS, newNonce());
        guard.check(message);
        clock.advanceSeconds(MAX_SKEW_SECONDS);

        FreshnessVerdict verdict = guard.check(message);

        assertEquals(FreshnessVerdict.REPLAYED, verdict);
    }

    @Test
    void check_ReplayAfterWindow_ReturnsClockSkew() {
        ChannelMessage message = message(NOW_SECONDS, newNonce());
        guard.check(message);
        clock.advanceSeconds(MAX_SKEW_SECONDS + 1);

        FreshnessVerdict verdict = guard.check(message);

        assertEquals(FreshnessVerdict.CLOCK_SKEW, verdict);
    }

    @Test
    void check_RejectedMessage_IsNotRemembered() {
        String nonce = newNonce();
        guard.check(message(NOW_SECONDS + MAX_SKEW_SECONDS + 1, nonce));

        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS, nonce));

        assertEquals(FreshnessVerdict.FRESH, verdict);
    }

    @Test
    void check_TimestampThatOverflowsSubtraction_ReturnsClockSkew() {
        FreshnessVerdict verdict = guard.check(message(NOW_SECONDS + Long.MIN_VALUE, newNonce()));

        assertEquals(FreshnessVerdict.CLOCK_SKEW, verdict);
    }

    @Test
    void check_FutureDatedReplayAfterNowWindow_ReturnsReplayed() {
        ChannelMessage message = message(NOW_SECONDS + MAX_SKEW_SECONDS, newNonce());
        guard.check(message);
        clock.advanceSeconds(MAX_SKEW_SECONDS + MAX_SKEW_SECONDS);

        FreshnessVerdict verdict = guard.check(message);

        assertEquals(FreshnessVerdict.REPLAYED, verdict);
    }

    private static ChannelMessage message(long timestamp, String nonce) {
        return new ChannelMessage(timestamp, nonce, BODY);
    }

    private static String newNonce() {
        return UUID.randomUUID().toString();
    }
}
