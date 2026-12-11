package mx.uv.fei.securevault.core.user;


import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;


public final class AccountSummary {

    private final Username username;
    private final Role role;

    public AccountSummary(Username username, Role role) {
        this.username = username;
        this.role = role;
    }

    public Username getUsername() {
        return username;
    }

    public Role getRole() {
        return role;
    }
}
