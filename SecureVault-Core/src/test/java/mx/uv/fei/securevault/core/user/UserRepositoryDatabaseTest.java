package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TimeZone;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.PasswordCheck;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.StoredPassword;
import mx.uv.fei.securevault.core.security.TestPasswords;
import mx.uv.fei.securevault.core.security.TotpVerifier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class UserRepositoryDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD is not set: skipping the MySQL test";
    private static final String LOCKED_USERNAME = "operador2";
    private static final String UNKNOWN_USERNAME = "nadie.registrado";
    private static final String SQL_LOCK_AT_FIXED_UTC_TIME =
            "UPDATE usuarios SET bloqueado_hasta = '2026-12-11 17:30:00' WHERE usuario = ?";
    private static final String SQL_UNLOCK =
            "UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL, totp_ultimo_paso = NULL "
                    + "WHERE usuario = ?";
    private static final Instant NOW = Instant.parse("2026-12-11T18:00:00Z");
    private static final int FAILURES_FOR_CAPPED_LOCK = 9;
    private static final int THIRD_FAILURE = 3;
    private static final int SIXTH_FAILURE = 6;
    private static final int SEVENTH_FAILURE = 7;
    private static final int EIGHTH_FAILURE = 8;
    private static final Duration TWO_MINUTES = Duration.ofMinutes(2);
    private static final Duration FOUR_MINUTES = Duration.ofMinutes(4);
    private static final Duration EIGHT_MINUTES = Duration.ofMinutes(8);
    private static final Duration ONE_MINUTE = Duration.ofMinutes(1);
    private static final Duration FIFTEEN_MINUTES = Duration.ofMinutes(15);
    private static final int USERNAME_PARAMETER = 1;
    private static final Instant LOCKED_UNTIL = Instant.parse("2026-12-11T17:30:00Z");
    private static final String NON_UTC_ZONE = "America/Mexico_City";
    private static final long TOTP_STEP = TotpVerifier.stepAt(NOW);
    private static final int PARALLEL_ATTEMPTS = 2;

    private final TimeZone originalZone = TimeZone.getDefault();
    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;
    private UserRepository repository;

    @BeforeEach
    public void connect() throws Exception {
        String password = System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        connectionFactory = new DatabaseConnectionFactory(config);
        repository = new UserRepository(connectionFactory);
    }

    @AfterEach
    public void restore() throws Exception {
        TimeZone.setDefault(originalZone);
        if (config != null) {
            runOnLockedUser(SQL_UNLOCK);
            config.clearSecrets();
        }
    }

    @Test
    public void findCredentials_SeededOperator_ReadsOperatorRole() throws Exception {
        Optional<Role> role = repository.findCredentials(Username.of(TestPasswords.OPERATOR_USERNAME))
                .map(UserCredentials::getRole);

        assertEquals(Optional.of(Role.OPERATOR), role);
    }

    @Test
    public void findCredentials_UnknownUser_ReturnsEmpty() throws Exception {
        Optional<UserCredentials> credentials = repository.findCredentials(Username.of(UNKNOWN_USERNAME));

        assertEquals(Optional.empty(), credentials);
    }

    @Test
    public void findCredentials_SeededOperator_ReadsHashOfDemoPassword() throws Exception {
        StoredPassword storedPassword = repository.findCredentials(Username.of(TestPasswords.OPERATOR_USERNAME))
                .map(UserCredentials::getStoredPassword).orElseThrow(IllegalStateException::new);
        PasswordHasher hasher = new PasswordHasher(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES,
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);

        PasswordCheck check = hasher.verify(Password.of(TestPasswords.OPERATOR_PASSWORD.toCharArray()),
                storedPassword);

        assertEquals(PasswordCheck.MATCH, check);
    }

    @Test
    public void findCredentials_LockReadInOtherDefaultZone_ReadsSameInstant() throws Exception {
        runOnLockedUser(SQL_LOCK_AT_FIXED_UTC_TIME);
        TimeZone.setDefault(TimeZone.getTimeZone(NON_UTC_ZONE));

        Optional<Instant> lockedUntil = repository.findCredentials(Username.of(LOCKED_USERNAME))
                .flatMap(UserCredentials::getLockedUntil);

        assertEquals(Optional.of(LOCKED_UNTIL), lockedUntil);
    }

    @Test
    public void recordFailedLogin_UnlockedAccount_IncrementsCounter() throws Exception {
        long userId = lockedUserId();

        repository.recordFailedLogin(userId, NOW);

        assertEquals(1, lockedUser().getFailedAttempts());
    }

    @Test
    public void recordFailedLogin_ThirdFailure_ReturnsUpdatedCount() throws Exception {
        failTimes(THIRD_FAILURE - 1);

        assertEquals(Optional.of(THIRD_FAILURE), repository.recordFailedLogin(lockedUserId(), NOW));
    }

    @Test
    public void recordFailedLogin_SixthFailure_LocksForTwoMinutes() throws Exception {
        Instant lastAttempt = failAtEachUnlock(SIXTH_FAILURE);

        assertEquals(Optional.of(lastAttempt.plus(TWO_MINUTES)), lockedUser().getLockedUntil());
    }

    @Test
    public void recordFailedLogin_SeventhFailure_LocksForFourMinutes() throws Exception {
        Instant lastAttempt = failAtEachUnlock(SEVENTH_FAILURE);

        assertEquals(Optional.of(lastAttempt.plus(FOUR_MINUTES)), lockedUser().getLockedUntil());
    }

    @Test
    public void recordFailedLogin_EighthFailure_LocksForEightMinutes() throws Exception {
        Instant lastAttempt = failAtEachUnlock(EIGHTH_FAILURE);

        assertEquals(Optional.of(lastAttempt.plus(EIGHT_MINUTES)), lockedUser().getLockedUntil());
    }

    @Test
    public void recordFailedLogin_FourthFailure_LeavesAccountUnlocked() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        assertEquals(Optional.empty(), lockedUser().getLockedUntil());
    }

    @Test
    public void recordFailedLogin_FifthFailure_LocksForOneMinute() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertEquals(Optional.of(NOW.plus(ONE_MINUTE)), lockedUser().getLockedUntil());
    }

    @Test
    public void recordFailedLogin_NinthFailure_CapsLockAtFifteenMinutes() throws Exception {
        Instant lastAttempt = failAtEachUnlock(FAILURES_FOR_CAPPED_LOCK);

        assertEquals(Optional.of(lastAttempt.plus(FIFTEEN_MINUTES)), lockedUser().getLockedUntil());
    }

    @Test
    public void recordFailedLogin_WhileLocked_ReturnsEmpty() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertEquals(Optional.empty(), repository.recordFailedLogin(lockedUserId(), NOW));
    }

    @Test
    public void recordSuccessfulLogin_AfterFailures_ResetsCounter() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD - 1);

        repository.recordSuccessfulLogin(lockedUserId(), NOW);

        assertEquals(0, lockedUser().getFailedAttempts());
    }

    @Test
    public void recordSuccessfulLogin_WhileLocked_ReturnsFalse() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertFalse(repository.recordSuccessfulLogin(lockedUserId(), NOW));
    }

    @Test
    public void recordSuccessfulLogin_AfterLockExpires_ReturnsTrue() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertTrue(repository.recordSuccessfulLogin(lockedUserId(), NOW.plus(ONE_MINUTE)));
    }

    @Test
    public void recordTotpStep_FirstStep_ReturnsTrue() throws Exception {
        assertTrue(repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW));
    }

    @Test
    public void recordTotpStep_SameStepTwice_ReturnsFalse() throws Exception {
        repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW);

        assertFalse(repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW));
    }

    @Test
    public void recordTotpStep_OlderStep_ReturnsFalse() throws Exception {
        repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW);

        assertFalse(repository.recordTotpStep(lockedUserId(), TOTP_STEP - 1, NOW));
    }

    @Test
    public void recordTotpStep_NewerStep_ReturnsTrue() throws Exception {
        repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW);

        assertTrue(repository.recordTotpStep(lockedUserId(), TOTP_STEP + 1, NOW));
    }

    @Test
    public void recordTotpStep_WhileLocked_ReturnsFalse() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertFalse(repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW));
    }

    @Test
    public void recordTotpStep_AfterLockExpires_ReturnsTrue() throws Exception {
        failTimes(LockoutPolicy.LOCK_THRESHOLD);

        assertTrue(repository.recordTotpStep(lockedUserId(), TOTP_STEP, NOW.plus(ONE_MINUTE)));
    }

    @Test
    public void recordTotpStep_SameStepInParallel_AcceptsOnlyOne() throws Exception {
        assertEquals(1, acceptedInParallel(lockedUserId(), TOTP_STEP));
    }

    private int acceptedInParallel(long userId, long step) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(PARALLEL_ATTEMPTS);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        int accepted = 0;
        try {
            for (int attempt = 0; attempt < PARALLEL_ATTEMPTS; attempt++) {
                results.add(executor.submit(() -> {
                    start.await();

                    return repository.recordTotpStep(userId, step, NOW);
                }));
            }
            start.countDown();
            for (Future<Boolean> result : results) {
                accepted += result.get() ? 1 : 0;
            }
        } finally {
            executor.shutdownNow();
        }

        return accepted;
    }

    private void failTimes(int times) throws SQLException {
        long userId = lockedUserId();
        for (int attempt = 0; attempt < times; attempt++) {
            repository.recordFailedLogin(userId, NOW);
        }
    }

    private Instant failAtEachUnlock(int times) throws SQLException {
        long userId = lockedUserId();
        Instant attemptTime = NOW;
        Instant lastAttempt = NOW;
        for (int attempt = 0; attempt < times; attempt++) {
            lastAttempt = attemptTime;
            repository.recordFailedLogin(userId, attemptTime);
            attemptTime = lockedUser().getLockedUntil().orElse(attemptTime);
        }

        return lastAttempt;
    }

    private long lockedUserId() throws SQLException {
        return lockedUser().getId();
    }

    private UserCredentials lockedUser() throws SQLException {
        return repository.findCredentials(Username.of(LOCKED_USERNAME)).orElseThrow(IllegalStateException::new);
    }

    private void runOnLockedUser(String sql) throws SQLException {
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(USERNAME_PARAMETER, LOCKED_USERNAME);
            statement.executeUpdate();
        }
    }
}
