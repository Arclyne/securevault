package mx.uv.fei.securevault.core.order;


import java.util.Optional;


final class StoredAuthorizer {

    private final Optional<String> username;
    private final Optional<String> role;
    private final Optional<byte[]> publicKey;

    StoredAuthorizer(Optional<String> username, Optional<String> role, Optional<byte[]> publicKey) {
        this.username = username;
        this.role = role;
        this.publicKey = publicKey;
    }

    Optional<String> getUsername() {
        return username;
    }

    Optional<String> getRole() {
        return role;
    }

    Optional<byte[]> getPublicKey() {
        return publicKey;
    }
}
