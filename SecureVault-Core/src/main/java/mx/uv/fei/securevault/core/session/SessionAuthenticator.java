package mx.uv.fei.securevault.core.session;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;

import mx.uv.fei.securevault.core.user.CredentialStore;
import mx.uv.fei.securevault.core.user.UserCredentials;


public final class SessionAuthenticator {

    private final TokenCodec codec;
    private final RevocationStore revocations;
    private final CredentialStore accounts;

    public SessionAuthenticator(TokenCodec codec, RevocationStore revocations, CredentialStore accounts) {
        this.codec = codec;
        this.revocations = revocations;
        this.accounts = accounts;
    }

    public SessionClaims authenticate(SessionToken token)
            throws InvalidSessionException, SQLException, GeneralSecurityException {
        SessionClaims claims = codec.read(token);
        if (revocations.isRevoked(claims.getTokenId())) {
            throw rejected(SessionProblem.REVOKED, claims);
        }
        if (!matchesAccount(claims, accounts.findCredentials(claims.getUsername()))) {
            throw rejected(SessionProblem.ACCOUNT_CHANGED, claims);
        }

        return claims;
    }

    private boolean matchesAccount(SessionClaims claims, Optional<UserCredentials> account) {
        return account.map(found -> found.isActive() && found.getId() == claims.getUserId()
                && found.getRole() == claims.getRole()).orElse(false);
    }

    private static InvalidSessionException rejected(SessionProblem problem, SessionClaims claims) {
        return new InvalidSessionException(SessionFailure.forSession(problem, claims));
    }
}
