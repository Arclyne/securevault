package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class ReplayGuardTest {

    private static final long NOW = 1765420000L;
    private static final long MAX_CLOCK_SKEW_SECONDS = 30L;
    private static final int MAX_REMEMBERED_NONCES = 2;
    private static final int LARGE_NONCE_CAP = 1000;
    private static final int CONCURRENT_ATTEMPTS = 16;
    private static final int CONCURRENT_ROUNDS = 200;
    private static final long CLOCK_JUMP_SECONDS = 100L;
    private static final String ROUND_NONCE_PREFIX = "round-nonce-";
    private static final String ROUND_FORMAT = "%04d";
    private static final String FIRST_NONCE = "a1b2c3d4-0000-4000-8000-000000000001";
    private static final String SECOND_NONCE = "a1b2c3d4-0000-4000-8000-000000000002";
    private static final String THIRD_NONCE = "a1b2c3d4-0000-4000-8000-000000000003";
    private static final String NONCE_WITH_NEWLINE = "a1b2c3d4-0000-4000\n8000-000000000001";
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
    public void check_FreshEnvelope_Accepts() {
        ProxyEnvelope envelope = envelopeAt(NOW, FIRST_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_TimestampAtPastEdge_Accepts() {
        ProxyEnvelope envelope = envelopeAt(NOW - MAX_CLOCK_SKEW_SECONDS, FIRST_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_TimestampAtFutureEdge_Accepts() {
        ProxyEnvelope envelope = envelopeAt(NOW + MAX_CLOCK_SKEW_SECONDS, FIRST_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_OldTimestamp_RejectsAsIntegrity() {
        ProxyEnvelope envelope = envelopeAt(NOW - MAX_CLOCK_SKEW_SECONDS - 1, FIRST_NONCE);

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_FutureTimestamp_RejectsAsIntegrity() {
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
    public void check_ReplayAtLastSecondOfWindow_RejectsAsIntegrity() throws Exception {
        replayGuard.check(envelopeAt(NOW, FIRST_NONCE));
        clock.setInstant(Instant.ofEpochSecond(NOW + MAX_CLOCK_SKEW_SECONDS));

        Optional<ErrorCategory> category = rejectionCategory(envelopeAt(NOW, FIRST_NONCE));

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), category);
    }

    @Test
    public void check_ClockMovedBackWithinSkew_StillRejectsReplay() throws Exception {
        replayGuard.check(envelopeAt(NOW, FIRST_NONCE));
        clock.setInstant(Instant.ofEpochSecond(NOW + MAX_CLOCK_SKEW_SECONDS + 1));
        replayGuard.check(envelopeAt(NOW + MAX_CLOCK_SKEW_SECONDS + 1, SECOND_NONCE));
        clock.setInstant(Instant.ofEpochSecond(NOW + 1));

        Optional<ErrorCategory> category = rejectionCategory(envelopeAt(NOW, FIRST_NONCE));

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), category);
    }

    @Test
    public void check_ClockMovedBackBeyondSkew_RejectsAsInternal() throws Exception {
        clock.setInstant(Instant.ofEpochSecond(NOW + CLOCK_JUMP_SECONDS));
        replayGuard.check(envelopeAt(NOW + CLOCK_JUMP_SECONDS, FIRST_NONCE));
        clock.setInstant(Instant.ofEpochSecond(NOW));

        Optional<ErrorCategory> category = rejectionCategory(envelopeAt(NOW, SECOND_NONCE));

        assertEquals(Optional.of(ErrorCategory.INTERNAL), category);
    }

    @Test
    public void check_DifferentNonce_Accepts() throws Exception {
        replayGuard.check(envelopeAt(NOW, FIRST_NONCE));
        ProxyEnvelope envelope = envelopeAt(NOW, SECOND_NONCE);

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_EmptyNonce_RejectsAsIntegrity() {
        ProxyEnvelope envelope = envelopeAt(NOW, UNSIGNED);

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_NonceShorterThanMinimum_RejectsAsIntegrity() {
        ProxyEnvelope envelope = envelopeAt(NOW, nonceOfLength(ReplayGuard.MIN_NONCE_LENGTH - 1));

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_NonceAtMaximumLength_Accepts() {
        ProxyEnvelope envelope = envelopeAt(NOW, nonceOfLength(ReplayGuard.MAX_NONCE_LENGTH));

        assertDoesNotThrow(() -> replayGuard.check(envelope));
    }

    @Test
    public void check_NonceLongerThanMaximum_RejectsAsIntegrity() {
        ProxyEnvelope envelope = envelopeAt(NOW, nonceOfLength(ReplayGuard.MAX_NONCE_LENGTH + 1));

        assertEquals(Optional.of(ErrorCategory.INTEGRITY), rejectionCategory(envelope));
    }

    @Test
    public void check_NonceWithNewline_RejectsAsIntegrity() {
        ProxyEnvelope envelope = envelopeAt(NOW, NONCE_WITH_NEWLINE);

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

    @Test
    public void check_SameNonceFromManyThreads_AcceptsOncePerRound() throws Exception {
        ReplayGuard sharedGuard = new ReplayGuard(clock, MAX_CLOCK_SKEW_SECONDS, LARGE_NONCE_CAP);

        int acceptedCount = countAcceptancesOverRounds(sharedGuard);

        assertEquals(CONCURRENT_ROUNDS, acceptedCount);
    }

    private int countAcceptancesOverRounds(ReplayGuard guard) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(CONCURRENT_ATTEMPTS);
        int acceptedCount = 0;
        try {
            for (int round = 0; round < CONCURRENT_ROUNDS; round++) {
                acceptedCount += countConcurrentAcceptances(executor, guard, envelopeAt(NOW, roundNonce(round)));
            }
        } finally {
            executor.shutdownNow();
        }

        return acceptedCount;
    }

    private String roundNonce(int round) {
        return ROUND_NONCE_PREFIX + String.format(ROUND_FORMAT, round);
    }

    private int countConcurrentAcceptances(ExecutorService executor, ReplayGuard guard, ProxyEnvelope envelope)
            throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int attempt = 0; attempt < CONCURRENT_ATTEMPTS; attempt++) {
            results.add(executor.submit(acceptanceTask(guard, envelope, start)));
        }
        start.countDown();

        return countAccepted(results);
    }

    private Callable<Boolean> acceptanceTask(ReplayGuard guard, ProxyEnvelope envelope, CountDownLatch start) {
        return () -> {
            start.await();
            boolean accepted = true;
            try {
                guard.check(envelope);
            } catch (RequestRejectedException e) {
                accepted = false;
            }

            return accepted;
        };
    }

    private int countAccepted(List<Future<Boolean>> results) throws Exception {
        int accepted = 0;
        for (Future<Boolean> result : results) {
            if (result.get()) {
                accepted++;
            }
        }

        return accepted;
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

    private String nonceOfLength(int length) {
        StringBuilder nonce = new StringBuilder();
        for (int index = 0; index < length; index++) {
            nonce.append(NONCE_CHARACTER);
        }

        return nonce.toString();
    }
}
