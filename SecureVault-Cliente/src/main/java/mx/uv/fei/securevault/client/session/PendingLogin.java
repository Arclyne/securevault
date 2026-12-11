package mx.uv.fei.securevault.client.session;

import mx.uv.fei.securevault.client.domain.Password;
import mx.uv.fei.securevault.client.domain.Username;


public final class PendingLogin implements AutoCloseable {

    private final Username username;
    private final Password password;

    public PendingLogin(Username username, Password password) {
        this.username = username;
        this.password = password;
    }

    public Username getUsername() {
        return username;
    }

    public Password getPassword() {
        return password;
    }

    @Override
    public void close() {
        password.close();
    }
}
