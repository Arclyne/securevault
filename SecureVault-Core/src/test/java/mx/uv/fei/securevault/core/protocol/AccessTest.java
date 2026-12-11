package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import mx.uv.fei.securevault.core.domain.Role;
import org.junit.jupiter.api.Test;


public class AccessTest {

    @Test
    public void open_Always_RequiresNoSession() {
        assertFalse(Access.open().requiresSession());
    }

    @Test
    public void open_AnyRole_IsNotListed() {
        assertFalse(Access.open().allows(Role.OPERATOR));
    }

    @Test
    public void anyRole_Always_RequiresSession() {
        assertTrue(Access.anyRole().requiresSession());
    }

    @Test
    public void anyRole_Auditor_IsAllowed() {
        assertTrue(Access.anyRole().allows(Role.AUDITOR));
    }

    @Test
    public void onlyFor_ListedRoles_RequireSession() {
        assertTrue(Access.onlyFor(Role.OPERATOR).requiresSession());
    }

    @Test
    public void onlyFor_SecondListedRole_IsAllowed() {
        assertTrue(Access.onlyFor(Role.OPERATOR, Role.AUTHORIZER).allows(Role.AUTHORIZER));
    }

    @Test
    public void onlyFor_OtherRole_IsDenied() {
        assertFalse(Access.onlyFor(Role.OPERATOR, Role.AUTHORIZER).allows(Role.AUDITOR));
    }
}
