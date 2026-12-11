package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.security.PublicKeyReader;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class SignerKeys {

    private final OrderStore store;

    SignerKeys(OrderStore store) {
        this.store = store;
    }

    PublicKey currentKeyOf(Connection connection, SessionClaims session) throws SQLException, OrderRefusedException {
        RequesterAccount account = store.findRequester(connection, session)
                .orElseThrow(() -> new OrderRefusedException(OrderRefusal.ACCOUNT_CHANGED));
        if (account.isRevoked()) {
            throw new OrderRefusedException(OrderRefusal.SESSION_REVOKED);
        }
        if (!account.matches(session)) {
            throw new OrderRefusedException(OrderRefusal.ACCOUNT_CHANGED);
        }

        return publicKeyOf(account);
    }

    private static PublicKey publicKeyOf(RequesterAccount account) throws OrderRefusedException {
        byte[] encoded = account.getPublicKey()
                .orElseThrow(() -> new OrderRefusedException(OrderRefusal.PUBLIC_KEY_UNAVAILABLE));
        PublicKey key;
        try {
            key = PublicKeyReader.read(encoded);
        } catch (GeneralSecurityException e) {
            throw new OrderRefusedException(OrderRefusal.PUBLIC_KEY_UNAVAILABLE, e);
        }

        return key;
    }
}
