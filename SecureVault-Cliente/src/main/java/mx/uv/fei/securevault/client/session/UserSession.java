package mx.uv.fei.securevault.client.session;

import mx.uv.fei.securevault.client.domain.Role;


public final class UserSession {

    private final String username;
    private final Role role;
    private final String token;

    public UserSession(String username, Role role, String token) {
        this.username = username;
        this.role = role;
        this.token = token;
    }

    public String getUsername() {
        return username;
    }

    public Role getRole() {
        return role;
    }

    public String getToken() {
        return token;
    }

    public String getSummary() {
        return username + " (" + role.getDisplayName() + ")";
    }
}
