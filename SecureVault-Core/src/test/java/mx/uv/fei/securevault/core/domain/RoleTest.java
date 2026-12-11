package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;

import org.junit.jupiter.api.Test;


public class RoleTest {

    private static final String AUTHORIZER_IN_DATABASE = "AUTORIZADOR";
    private static final String UNKNOWN_ROLE = "ADMIN";
    private static final String OPERATOR_IN_DATABASE = "OPERADOR";
    private static final String AUDITOR_IN_DATABASE = "AUDITOR";

    @Test
    public void fromDatabaseValue_Operador_ReturnsOperator() {
        assertEquals(Optional.of(Role.OPERATOR), Role.fromDatabaseValue(OPERATOR_IN_DATABASE));
    }

    @Test
    public void fromDatabaseValue_Auditor_ReturnsAuditor() {
        assertEquals(Optional.of(Role.AUDITOR), Role.fromDatabaseValue(AUDITOR_IN_DATABASE));
    }

    @Test
    public void fromDatabaseValue_SpanishName_ReturnsRole() {
        assertEquals(Optional.of(Role.AUTHORIZER), Role.fromDatabaseValue(AUTHORIZER_IN_DATABASE));
    }

    @Test
    public void fromDatabaseValue_UnknownName_ReturnsEmpty() {
        assertEquals(Optional.empty(), Role.fromDatabaseValue(UNKNOWN_ROLE));
    }
}
