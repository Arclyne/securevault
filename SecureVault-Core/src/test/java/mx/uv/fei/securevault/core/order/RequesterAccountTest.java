package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.Test;


public class RequesterAccountTest {

    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final String OTHER_USER = "operador2";
    private static final boolean ACTIVE = true;
    private static final boolean INACTIVE = false;
    private static final boolean NOT_REVOKED = false;

    private final SessionClaims session = TestSessions.operatorClaims(ISSUED_AT);
    private final String sessionUser = session.getUsername().getValue();

    private static RequesterAccount account(String username, Role role, boolean active) {
        return new RequesterAccount(username, role, active, NOT_REVOKED, Optional.empty());
    }

    @Test
    public void matches_SameAccount_ReturnsTrue() {
        assertTrue(account(sessionUser, Role.OPERATOR, ACTIVE).matches(session));
    }

    @Test
    public void matches_InactiveAccount_ReturnsFalse() {
        assertFalse(account(sessionUser, Role.OPERATOR, INACTIVE).matches(session));
    }

    @Test
    public void matches_OtherUsername_ReturnsFalse() {
        assertFalse(account(OTHER_USER, Role.OPERATOR, ACTIVE).matches(session));
    }

    @Test
    public void matches_OtherRole_ReturnsFalse() {
        assertFalse(account(sessionUser, Role.AUTHORIZER, ACTIVE).matches(session));
    }
}
