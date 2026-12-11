package mx.uv.fei.securevault.core.session;


import java.util.HashSet;
import java.util.Set;


public final class InMemoryRevocationStore implements RevocationStore {

    private final Set<String> revokedTokenIds = new HashSet<>();

    @Override
    public synchronized boolean isRevoked(String tokenId) {
        return revokedTokenIds.contains(tokenId);
    }

    @Override
    public synchronized boolean revoke(SessionClaims claims) {
        return revokedTokenIds.add(claims.getTokenId());
    }
}
