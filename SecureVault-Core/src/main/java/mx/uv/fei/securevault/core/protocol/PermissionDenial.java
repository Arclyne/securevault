package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.Username;


public final class PermissionDenial {

    private final Username username;
    private final Action action;

    public PermissionDenial(Username username, Action action) {
        this.username = username;
        this.action = action;
    }

    public Username getUsername() {
        return username;
    }

    public Action getAction() {
        return action;
    }
}
