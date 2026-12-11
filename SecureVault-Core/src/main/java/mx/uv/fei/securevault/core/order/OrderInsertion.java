package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.security.PublicKeyReader;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class OrderInsertion implements OrderWrite {

    private final SessionClaims requester;
    private final SealedOrder order;
    private final OrderStore store;
    private final SignatureVerifier verifier;

    OrderInsertion(SessionClaims requester, SealedOrder order, OrderStore store, SignatureVerifier verifier) {
        this.requester = requester;
        this.order = order;
        this.store = store;
        this.verifier = verifier;
    }

    @Override
    public Folio getFolio() {
        return order.getSigned().getOrder().getFolio();
    }

    @Override
    public OrderTimestamp getCreatedAt() {
        return order.getSigned().getOrder().getCreatedAt();
    }

    @Override
    public void writeTo(Connection connection) throws SQLException, GeneralSecurityException, OrderRefusedException {
        RequesterAccount account = store.findRequester(connection, requester)
                .orElseThrow(() -> new OrderRefusedException(OrderRefusal.ACCOUNT_CHANGED));
        if (account.isRevoked()) {
            throw new OrderRefusedException(OrderRefusal.SESSION_REVOKED);
        }
        if (!account.matches(requester)) {
            throw new OrderRefusedException(OrderRefusal.ACCOUNT_CHANGED);
        }
        SignedOrder signed = order.getSigned();
        if (!verifier.verify(publicKeyOf(account), SignedOrderContent.of(signed.getOrder()), signed.getSignature())) {
            throw new OrderRefusedException(OrderRefusal.INVALID_SIGNATURE);
        }
        store.insert(connection, requester.getUserId(), order);
    }

    private PublicKey publicKeyOf(RequesterAccount account) throws OrderRefusedException {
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
