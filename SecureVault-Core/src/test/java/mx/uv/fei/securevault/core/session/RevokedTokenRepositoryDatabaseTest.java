package mx.uv.fei.securevault.core.session;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.time.Instant;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.AppConfigLoader;
import mx.uv.fei.securevault.core.config.TestEnvironment;
import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class RevokedTokenRepositoryDatabaseTest {

    private static final String CONFIG_FILE = "config.properties";
    private static final String SKIP_MESSAGE = "SV_DB_PASSWORD is not set: skipping the MySQL test";
    private static final String SEEDED_USER = "operador1";
    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");

    private AppConfig config;
    private RevokedTokenRepository repository;
    private SessionClaims claims;

    @BeforeEach
    public void connect() throws Exception {
        String password = System.getenv(AppConfigLoader.DB_PASSWORD_VARIABLE);
        assumeTrue(password != null && !password.isEmpty(), SKIP_MESSAGE);
        config = AppConfigLoader.load(CONFIG_FILE, TestEnvironment::readWithTestDefaults);
        DatabaseConnectionFactory connectionFactory = new DatabaseConnectionFactory(config);
        repository = new RevokedTokenRepository(connectionFactory);
        long userId = new UserRepository(connectionFactory).findCredentials(Username.of(SEEDED_USER))
                .orElseThrow(IllegalStateException::new).getId();
        SessionClaims template = TestSessions.operatorClaims(NOW);
        claims = new SessionClaims(userId, template.getUsername(), template.getRole(), template.getTokenId(),
                template.getIssuedAt(), template.getExpiresAt());
    }

    @AfterEach
    public void clearSecrets() {
        if (config != null) {
            config.clearSecrets();
        }
    }

    @Test
    public void isRevoked_UnknownToken_ReturnsFalse() throws Exception {
        assertFalse(repository.isRevoked(claims.getTokenId()));
    }

    @Test
    public void revoke_NewToken_ReturnsTrue() throws Exception {
        assertTrue(repository.revoke(claims));
    }

    @Test
    public void revoke_NewToken_MarksItRevoked() throws Exception {
        repository.revoke(claims);

        assertTrue(repository.isRevoked(claims.getTokenId()));
    }

    @Test
    public void revoke_SameTokenTwice_ReturnsFalse() throws Exception {
        repository.revoke(claims);

        assertFalse(repository.revoke(claims));
    }
}
