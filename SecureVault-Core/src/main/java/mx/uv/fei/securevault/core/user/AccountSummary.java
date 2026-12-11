package mx.uv.fei.securevault.core.user;


import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;


public final class AccountSummary {

    private final long id;
    private final Username username;
    private final Role role;

    public AccountSummary(long id, Username username, Role role) {
        this.id = id;
        this.username = username;
        this.role = role;
    }

    public long getId() {
        return id;
    }

    public Username getUsername() {
        return username;
    }

    public Role getRole() {
        return role;
    }
}
