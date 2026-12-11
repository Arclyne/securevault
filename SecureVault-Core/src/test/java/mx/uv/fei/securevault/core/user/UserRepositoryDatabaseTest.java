package mx.uv.fei.securevault.core.user;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Calendar;
import java.util.Optional;
import java.util.TimeZone;
import java.util.concurrent.Semaphore;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Password;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.protocol.TestProxySigner;
import mx.uv.fei.securevault.core.security.PasswordCheck;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.TestPasswords;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class UserRepositoryDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "Sin SV_DB_PASSWORD: se omite la prueba con MySQL";
    private static final String UNUSED_KEYSTORE_PASSWORD = "not-used-in-database-tests";
    private static final String LOCKED_USERNAME = "operador2";
    private static final String UNKNOWN_USERNAME = "nadie.registrado";
    private static final String SQL_SET_LOCKED_UNTIL = "UPDATE usuarios SET bloqueado_hasta = ? WHERE usuario = ?";
    private static final int LOCKED_UNTIL_PARAMETER = 1;
    private static final int USERNAME_PARAMETER = 2;
    private static final Instant LOCKED_UNTIL = Instant.parse("2026-12-11T17:30:00Z");
    private static final String UTC_ZONE = "UTC";
    private static final String NON_UTC_ZONE = "America/Mexico_City";

    private final TimeZone originalZone = TimeZone.getDefault();
    private AppConfig config;
    private DatabaseConnectionFactory connectionFactory;
    private UserRepository repository;

    @BeforeEach
    public void connect() throws Exception {
        String password = System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, UserRepositoryDatabaseTest::readTestEnvironment);
        connectionFactory = new DatabaseConnectionFactory(config);
        repository = new UserRepository(connectionFactory);
    }

    @AfterEach
    public void restore() throws Exception {
        TimeZone.setDefault(originalZone);
        if (config != null) {
            setLockedUntil(Optional.empty());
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
    public void findCredentials_SeededOperator_MatchesDemoPassword() throws Exception {
        UserCredentials credentials = repository.findCredentials(Username.of(TestPasswords.OPERATOR_USERNAME)).get();
        PasswordHasher hasher = new PasswordHasher(new Semaphore(PasswordHasher.DEFAULT_MAX_CONCURRENT_HASHES),
                PasswordHasher.DEFAULT_PERMIT_WAIT_MILLIS);

        PasswordCheck check = hasher.verify(Password.of(TestPasswords.OPERATOR_PASSWORD.toCharArray()),
                credentials.getStoredPassword());

        assertEquals(PasswordCheck.MATCH, check);
    }

    @Test
    public void findCredentials_LockReadInOtherDefaultZone_ReadsSameInstant() throws Exception {
        TimeZone.setDefault(TimeZone.getTimeZone(UTC_ZONE));
        setLockedUntil(Optional.of(LOCKED_UNTIL));
        TimeZone.setDefault(TimeZone.getTimeZone(NON_UTC_ZONE));

        Optional<Instant> lockedUntil = repository.findCredentials(Username.of(LOCKED_USERNAME))
                .flatMap(UserCredentials::getLockedUntil);

        assertEquals(Optional.of(LOCKED_UNTIL), lockedUntil);
    }

    private void setLockedUntil(Optional<Instant> lockedUntil) throws SQLException {
        Calendar utc = Calendar.getInstance(TimeZone.getTimeZone(UTC_ZONE));
        try (Connection connection = connectionFactory.open();
             PreparedStatement statement = connection.prepareStatement(SQL_SET_LOCKED_UNTIL)) {
            statement.setTimestamp(LOCKED_UNTIL_PARAMETER, lockedUntil.map(Timestamp::from).orElse(null), utc);
            statement.setString(USERNAME_PARAMETER, LOCKED_USERNAME);
            statement.executeUpdate();
        }
    }

    private static String readTestEnvironment(String variable) {
        String value = System.getenv(variable);
        if (value == null && AppConfigLoader.KEYSTORE_PASSWORD_VARIABLE.equals(variable)) {
            value = UNUSED_KEYSTORE_PASSWORD;
        }
        if (value == null && isHmacKeyVariable(variable)) {
            value = TestProxySigner.ENCODED_KEY;
        }

        return value;
    }

    private static boolean isHmacKeyVariable(String variable) {
        return AppConfigLoader.PROXY_KEY_VARIABLE.equals(variable)
                || AppConfigLoader.SECURITY_LOG_KEY_VARIABLE.equals(variable);
    }
}
