package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.SessionClaims;


public final class OrderDecider {

    private final ConnectionSource connections;
    private final OrderStore store;
    private final DecisionInspection inspection;

    public OrderDecider(DatabaseConnectionFactory connectionFactory, FieldCipher cipher, SignatureVerifier verifier) {
        this(connectionFactory::open, new OrderRepository(), cipher, verifier);
    }

    private OrderDecider(ConnectionSource connections, OrderStore store, FieldCipher cipher,
                         SignatureVerifier verifier) {
        this(connections, store, new DecisionInspection(store, new StoredOrderRepository(),
                new OrderOpener(cipher, verifier), verifier));
    }

    OrderDecider(ConnectionSource connections, OrderStore store, DecisionInspection inspection) {
        this.connections = connections;
        this.store = store;
        this.inspection = inspection;
    }

    public OpenedOrder review(SignedDecision decision, SessionClaims authorizer)
            throws SQLException, GeneralSecurityException, OrderRefusedException, OrderTamperedException {
        OpenedOrder order;
        try (Connection connection = connections.open()) {
            order = inspection.inspect(connection, decision, authorizer);
        }

        return order;
    }

    public DecisionWrite prepare(SignedDecision decision, SessionClaims authorizer) {
        return new DecisionRecording(authorizer, decision, inspection, store);
    }
}
