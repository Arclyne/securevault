package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class DecisionInspection {

    private final SignerKeys signerKeys;
    private final OrderLookup lookup;
    private final OrderOpener opener;
    private final SignatureVerifier verifier;

    DecisionInspection(OrderStore store, OrderLookup lookup, OrderOpener opener, SignatureVerifier verifier) {
        this.signerKeys = new SignerKeys(store);
        this.lookup = lookup;
        this.opener = opener;
        this.verifier = verifier;
    }

    OpenedOrder inspect(Connection connection, SignedDecision decision, SessionClaims authorizer)
            throws SQLException, GeneralSecurityException, OrderRefusedException, OrderTamperedException {
        if (authorizer.getRole() != Role.AUTHORIZER) {
            throw new OrderRefusedException(OrderRefusal.NOT_AUTHORIZER);
        }
        PublicKey authorizerKey = signerKeys.currentKeyOf(connection, authorizer);
        OpenedOrder order = pendingOrderOf(connection, decision, authorizer);
        if (!verifier.verify(authorizerKey, SignedDecisionContent.of(order, decision.getTerms()),
                decision.getSignature())) {
            throw new OrderRefusedException(OrderRefusal.INVALID_SIGNATURE);
        }

        return order;
    }

    private OpenedOrder pendingOrderOf(Connection connection, SignedDecision decision, SessionClaims authorizer)
            throws SQLException, GeneralSecurityException, OrderRefusedException, OrderTamperedException {
        StoredOrder stored = lookup.findByFolio(connection, decision.getFolio())
                .orElseThrow(() -> new OrderRefusedException(OrderRefusal.ORDER_NOT_FOUND));
        OpenedOrder order = opener.open(stored);
        if (order.getStatus() != OrderStatus.PENDING) {
            throw new OrderRefusedException(OrderRefusal.ORDER_NOT_PENDING);
        }
        if (order.getRequester().equals(authorizer.getUsername())) {
            throw new OrderRefusedException(OrderRefusal.SELF_DECISION);
        }

        return order;
    }
}
