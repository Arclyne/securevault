package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class ReplayGuardTest {

    private static final long NOW = 1765420000L;
    private static final long MAX_CLOCK_SKEW_SECONDS = 30L;
    private static final int MAX_REMEMBERED_NONCES = 2;
    private static final String FIRST_NONCE = "nonce-1";
    private static final String SECOND_NONCE = "nonce-2";
    private static final String THIRD_NONCE = "nonce-3";
    private static final String EMPTY_NONCE = "";
    private static final String UNSIGNED = "";
    private static final char NONCE_CHARACTER = 'a';

    private MutableClock clock;
    private ReplayGuard replayGuard;

    @BeforeEach
    public void createGuard() {
        clock = new MutableClock(Instant.ofEpochSecond(NOW));
        replayGuard = new ReplayGuard(clock, MAX_CLOCK_SKEW_SECONDS, MAX_REMEMBERED_NONCES);
    }

    @Test
    public void check_FreshEnvelope_Accepts() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW, FIRST_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_TimestampAtPastEdge_Accepts() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW - MAX_CLOCK_SKEW_SECONDS, FIRST_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_TimestampAtFutureEdge_Accepts() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW + MAX_CLOCK_SKEW_SECONDS, FIRST_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_OldTimestamp_RejectsAsIntegrity() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW - MAX_CLOCK_SKEW_SECONDS - 1, FIRST_NONCE);

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_FutureTimestamp_RejectsAsIntegrity() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW + MAX_CLOCK_SKEW_SECONDS + 1, FIRST_NONCE);

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_RepeatedNonce_RejectsAsIntegrity() throws Exception {
        replayGuard.check(envelopeAt(NOW, FIRST_NONCE));

        Optional<ErrorCategory> category = rejectionCategory(envelopeAt(NOW, FIRST_NONCE));

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), category);
    }

    @Test
    public void check_DifferentNonce_Accepts() throws Exception {
        replayGuard.check(envelopeAt(NOW, FIRST_NONCE));
        ProxyEnvelope envelope = envelopeAt(NOW, SECOND_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_EmptyNonce_RejectsAsIntegrity() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW, EMPTY_NONCE);

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_TooLongNonce_RejectsAsIntegrity() throws Exception {
        ProxyEnvelope envelope = envelopeAt(NOW, longNonce());

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_RememberedNoncesAtCap_RejectsAsInternal() throws Exception {
        replayGuard.check(envelopeAt(NOW, FIRST_NONCE));
        replayGuard.check(envelopeAt(NOW, SECOND_NONCE));

        Optional<ErrorCategory> category = rejectionCategory(envelopeAt(NOW, THIRD_NONCE));

        assertEquals(Optional.of(ErrorCategory.INTERNAL), category);
    }

    @Test
    public void check_ExpiredNoncesForgotten_AcceptsNewNonce() throws Exception {
        replayGuard.check(envelopeAt(NOW - MAX_CLOCK_SKEW_SECONDS, FIRST_NONCE));
        replayGuard.check(envelopeAt(NOW - MAX_CLOCK_SKEW_SECONDS, SECOND_NONCE));
        clock.setInstant(Instant.ofEpochSecond(NOW + 1));
        ProxyEnvelope envelope = envelopeAt(NOW + 1, THIRD_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    private Optional<ErrorCategory> rejectionCategory(ProxyEnvelope envelope) {
        Optional<ErrorCategory> category = Optional.empty();
        try {
            replayGuard.check(envelope);
        } catch (RequestRejectedException e) {
            category = Optional.of(e.getCategory());
        }

        return category;
    }

    private ProxyEnvelope envelopeAt(long timestamp, String nonce) {
        return new ProxyEnvelope(TestProxySigner.KEY_ID, timestamp, nonce, TestProxySigner.PING_BODY, UNSIGNED);
    }

    private String longNonce() {
        StringBuilder nonce = new StringBuilder();
        for (int index = 0; index <= ReplayGuard.MAX_NONCE_LENGTH; index++) {
            nonce.append(NONCE_CHARACTER);
        }

        return nonce.toString();
    }
}
