package mx.uv.fei.securevault.core.protocol;


import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Role;


public enum Action {
    PING("PING", Access.open()),
    LOGIN("LOGIN", Access.open()),
    LOGOUT("LOGOUT", Access.anyRole()),
    CREATE_ORDER("CREATE_ORDER", Access.onlyFor(Role.OPERATOR)),
    LIST_PENDING_ORDERS("LIST_PENDING_ORDERS", Access.onlyFor(Role.AUTHORIZER)),
    GET_ORDER("GET_ORDER", Access.onlyFor(Role.AUTHORIZER)),
    DECIDE_ORDER("DECIDE_ORDER", Access.onlyFor(Role.AUTHORIZER)),
    LIST_AUDIT_LOG("LIST_AUDIT_LOG", Access.onlyFor(Role.AUDITOR)),
    VERIFY_INTEGRITY("VERIFY_INTEGRITY", Access.onlyFor(Role.AUDITOR));

    private final String protocolValue;
    private final Access access;

    Action(String protocolValue, Access access) {
        this.protocolValue = protocolValue;
        this.access = access;
    }

    public static Optional<Action> fromProtocolValue(String value) {
        Optional<Action> found = Optional.empty();
        for (Action candidate : values()) {
            if (candidate.protocolValue.equals(value)) {
                found = Optional.of(candidate);
            }
        }

        return found;
    }

    public String getProtocolValue() {
        return protocolValue;
    }

    public Access getAccess() {
        return access;
    }
}
