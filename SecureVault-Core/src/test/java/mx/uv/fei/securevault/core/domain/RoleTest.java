package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;

import org.junit.jupiter.api.Test;


public class RoleTest {

    private static final String AUTHORIZER_IN_DATABASE = "AUTORIZADOR";
    private static final String UNKNOWN_ROLE = "ADMIN";

    @Test
    public void fromDatabaseValue_SpanishName_ReturnsRole() {
        assertEquals(Optional.of(Role.AUTHORIZER), Role.fromDatabaseValue(AUTHORIZER_IN_DATABASE));
    }

    @Test
    public void fromDatabaseValue_UnknownName_ReturnsEmpty() {
        assertEquals(Optional.empty(), Role.fromDatabaseValue(UNKNOWN_ROLE));
    }
}
