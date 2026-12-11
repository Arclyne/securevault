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
    private static final String LIST_PENDING_ORDERS_VALUE = "LIST_PENDING_ORDERS";
    private static final String GET_ORDER_VALUE = "GET_ORDER";
    private static final String DECIDE_ORDER_VALUE = "DECIDE_ORDER";
    private static final String LIST_AUDIT_LOG_VALUE = "LIST_AUDIT_LOG";
    private static final String VERIFY_INTEGRITY_VALUE = "VERIFY_INTEGRITY";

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
    public void fromProtocolValue_ListPendingOrders_ReturnsListPendingOrders() {
        Action action = Action.fromProtocolValue(LIST_PENDING_ORDERS_VALUE).get();

        assertEquals(Action.LIST_PENDING_ORDERS, action);
    }

    @Test
    public void fromProtocolValue_GetOrder_ReturnsGetOrder() {
        Action action = Action.fromProtocolValue(GET_ORDER_VALUE).get();

        assertEquals(Action.GET_ORDER, action);
    }

    @Test
    public void getAccess_ListPendingOrders_AllowsAuthorizer() {
        assertTrue(Action.LIST_PENDING_ORDERS.getAccess().allows(Role.AUTHORIZER));
    }

    @Test
    public void getAccess_ListPendingOrders_DeniesOperator() {
        assertFalse(Action.LIST_PENDING_ORDERS.getAccess().allows(Role.OPERATOR));
    }

    @Test
    public void getAccess_ListPendingOrders_DeniesAuditor() {
        assertFalse(Action.LIST_PENDING_ORDERS.getAccess().allows(Role.AUDITOR));
    }

    @Test
    public void fromProtocolValue_DecideOrder_ReturnsDecideOrder() {
        Action action = Action.fromProtocolValue(DECIDE_ORDER_VALUE).get();

        assertEquals(Action.DECIDE_ORDER, action);
    }

    @Test
    public void fromProtocolValue_ListAuditLog_ReturnsListAuditLog() {
        Action action = Action.fromProtocolValue(LIST_AUDIT_LOG_VALUE).get();

        assertEquals(Action.LIST_AUDIT_LOG, action);
    }

    @Test
    public void fromProtocolValue_VerifyIntegrity_ReturnsVerifyIntegrity() {
        Action action = Action.fromProtocolValue(VERIFY_INTEGRITY_VALUE).get();

        assertEquals(Action.VERIFY_INTEGRITY, action);
    }

    @Test
    public void getAccess_VerifyIntegrity_AllowsAuditor() {
        assertTrue(Action.VERIFY_INTEGRITY.getAccess().allows(Role.AUDITOR));
    }

    @Test
    public void getAccess_VerifyIntegrity_DeniesOperator() {
        assertFalse(Action.VERIFY_INTEGRITY.getAccess().allows(Role.OPERATOR));
    }

    @Test
    public void getAccess_VerifyIntegrity_DeniesAuthorizer() {
        assertFalse(Action.VERIFY_INTEGRITY.getAccess().allows(Role.AUTHORIZER));
    }

    @Test
    public void getAccess_ListAuditLog_AllowsAuditor() {
        assertTrue(Action.LIST_AUDIT_LOG.getAccess().allows(Role.AUDITOR));
    }

    @Test
    public void getAccess_ListAuditLog_DeniesOperator() {
        assertFalse(Action.LIST_AUDIT_LOG.getAccess().allows(Role.OPERATOR));
    }

    @Test
    public void getAccess_ListAuditLog_DeniesAuthorizer() {
        assertFalse(Action.LIST_AUDIT_LOG.getAccess().allows(Role.AUTHORIZER));
    }

    @Test
    public void getAccess_DecideOrder_AllowsAuthorizer() {
        assertTrue(Action.DECIDE_ORDER.getAccess().allows(Role.AUTHORIZER));
    }

    @Test
    public void getAccess_DecideOrder_DeniesOperator() {
        assertFalse(Action.DECIDE_ORDER.getAccess().allows(Role.OPERATOR));
    }

    @Test
    public void getAccess_DecideOrder_DeniesAuditor() {
        assertFalse(Action.DECIDE_ORDER.getAccess().allows(Role.AUDITOR));
    }

    @Test
    public void getAccess_GetOrder_AllowsAuthorizer() {
        assertTrue(Action.GET_ORDER.getAccess().allows(Role.AUTHORIZER));
    }

    @Test
    public void getAccess_GetOrder_DeniesOperator() {
        assertFalse(Action.GET_ORDER.getAccess().allows(Role.OPERATOR));
    }

    @Test
    public void getAccess_GetOrder_DeniesAuditor() {
        assertFalse(Action.GET_ORDER.getAccess().allows(Role.AUDITOR));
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
