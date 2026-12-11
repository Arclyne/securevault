package mx.uv.fei.securevault.client.session;

import mx.uv.fei.securevault.client.domain.Role;


public final class UserSession {

    private final String username;
    private final Role role;

    public UserSession(String username, Role role) {
        this.username = username;
        this.role = role;
    }

    public String getUsername() {
        return username;
    }

    public Role getRole() {
        return role;
    }

    public String getSummary() {
        return username + " (" + role.getDisplayName() + ")";
    }
}
