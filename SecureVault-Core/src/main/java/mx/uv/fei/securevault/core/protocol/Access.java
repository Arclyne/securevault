package mx.uv.fei.securevault.core.protocol;


import java.util.EnumSet;
import java.util.Set;

import mx.uv.fei.securevault.core.domain.Role;


public final class Access {

    private final boolean sessionRequired;
    private final Set<Role> allowedRoles;

    private Access(boolean sessionRequired, Set<Role> allowedRoles) {
        this.sessionRequired = sessionRequired;
        this.allowedRoles = EnumSet.copyOf(allowedRoles);
    }

    public static Access open() {
        return new Access(false, EnumSet.noneOf(Role.class));
    }

    public static Access anyRole() {
        return new Access(true, EnumSet.allOf(Role.class));
    }

    public static Access onlyFor(Role role, Role... otherRoles) {
        return new Access(true, EnumSet.of(role, otherRoles));
    }

    public boolean requiresSession() {
        return sessionRequired;
    }

    public boolean allows(Role role) {
        return allowedRoles.contains(role);
    }
}
