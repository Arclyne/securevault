package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class OrderInsertion implements OrderWrite {

    private final SessionClaims requester;
    private final SealedOrder order;
    private final OrderStore store;
    private final SignatureVerifier verifier;
    private final SignerKeys signerKeys;

    OrderInsertion(SessionClaims requester, SealedOrder order, OrderStore store, SignatureVerifier verifier) {
        this.requester = requester;
        this.order = order;
        this.store = store;
        this.verifier = verifier;
        this.signerKeys = new SignerKeys(store);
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
        PublicKey key = signerKeys.currentKeyOf(connection, requester);
        SignedOrder signed = order.getSigned();
        if (!verifier.verify(key, SignedOrderContent.of(signed.getOrder()), signed.getSignature())) {
            throw new OrderRefusedException(OrderRefusal.INVALID_SIGNATURE);
        }
        store.insert(connection, requester.getUserId(), order);
    }
}
