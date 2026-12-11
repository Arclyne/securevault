package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.stream.Collectors;

import mx.uv.fei.securevault.core.domain.Role;
import org.junit.jupiter.api.Test;


public class ActionTest {

    private static final String PING_VALUE = "PING";
    private static final String LOWERCASE_PING_VALUE = "ping";
    private static final String UNKNOWN_VALUE = "DELETE_ALL";
    private static final String LOGOUT_VALUE = "LOGOUT";
    private static final String CREATE_ORDER_VALUE = "CREATE_ORDER";

    @Test
    public void fromProtocolValue_KnownValue_ReturnsAction() {
        Action action = Action.fromProtocolValue(PING_VALUE).get();

        assertEquals(Action.PING, action);
    }

    @Test
    public void fromProtocolValue_Logout_ReturnsLogout() {
        Action action = Action.fromProtocolValue(LOGOUT_VALUE).get();

        assertEquals(Action.LOGOUT, action);
    }

    @Test
    public void fromProtocolValue_CreateOrder_ReturnsCreateOrder() {
        Action action = Action.fromProtocolValue(CREATE_ORDER_VALUE).get();

        assertEquals(Action.CREATE_ORDER, action);
    }

    @Test
    public void getAccess_CreateOrder_AllowsOperator() {
        assertTrue(Action.CREATE_ORDER.getAccess().allows(Role.OPERATOR));
    }

    @Test
    public void getAccess_CreateOrder_DeniesAuthorizer() {
        assertFalse(Action.CREATE_ORDER.getAccess().allows(Role.AUTHORIZER));
    }

    @Test
    public void getAccess_CreateOrder_DeniesAuditor() {
        assertFalse(Action.CREATE_ORDER.getAccess().allows(Role.AUDITOR));
    }

    @Test
    public void getAccess_Ping_RequiresNoSession() {
        assertFalse(Action.PING.getAccess().requiresSession());
    }

    @Test
    public void getAccess_Login_RequiresNoSession() {
        assertFalse(Action.LOGIN.getAccess().requiresSession());
    }

    @Test
    public void getAccess_Logout_RequiresSession() {
        assertTrue(Action.LOGOUT.getAccess().requiresSession());
    }

    @Test
    public void values_ActionsWithoutSession_AreOnlyPingAndLogin() {
        EnumSet<Action> openActions = Arrays.stream(Action.values())
                .filter(action -> !action.getAccess().requiresSession())
                .collect(Collectors.toCollection(() -> EnumSet.noneOf(Action.class)));

        assertEquals(EnumSet.of(Action.PING, Action.LOGIN), openActions);
    }

    @Test
    public void getAccess_Logout_AllowsAuditor() {
        assertTrue(Action.LOGOUT.getAccess().allows(Role.AUDITOR));
    }

    @Test
    public void fromProtocolValue_UnknownValue_ReturnsEmpty() {
        boolean found = Action.fromProtocolValue(UNKNOWN_VALUE).isPresent();

        assertFalse(found);
    }

    @Test
    public void fromProtocolValue_DifferentCase_ReturnsEmpty() {
        boolean found = Action.fromProtocolValue(LOWERCASE_PING_VALUE).isPresent();

        assertFalse(found);
    }
}
