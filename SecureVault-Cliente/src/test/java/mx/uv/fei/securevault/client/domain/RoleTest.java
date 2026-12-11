package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Optional;

import org.junit.jupiter.api.Test;


class RoleTest {

    private static final String AUTHORIZER_VALUE = "AUTORIZADOR";
    private static final String UNKNOWN_VALUE = "ADMIN";

    @Test
    void fromDatabaseValue_KnownValue_ReturnsRole() {
        Optional<Role> role = Role.fromDatabaseValue(AUTHORIZER_VALUE);

        assertEquals(Optional.of(Role.AUTHORIZER), role);
    }

    @Test
    void fromDatabaseValue_UnknownValue_ReturnsEmpty() {
        Optional<Role> role = Role.fromDatabaseValue(UNKNOWN_VALUE);

        assertFalse(role.isPresent());
    }
}
