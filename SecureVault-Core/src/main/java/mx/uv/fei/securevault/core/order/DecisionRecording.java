package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.session.SessionClaims;


final class DecisionRecording implements DecisionWrite {

    private final SessionClaims authorizer;
    private final SignedDecision decision;
    private final DecisionInspection inspection;
    private final OrderStore store;

    DecisionRecording(SessionClaims authorizer, SignedDecision decision, DecisionInspection inspection,
                      OrderStore store) {
        this.authorizer = authorizer;
        this.decision = decision;
        this.inspection = inspection;
        this.store = store;
    }

    @Override
    public Folio getFolio() {
        return decision.getFolio();
    }

    @Override
    public Decision getDecision() {
        return decision.getTerms().getDecision();
    }

    @Override
    public OrderTimestamp getDecidedAt() {
        return decision.getTerms().getDecidedAt();
    }

    @Override
    public void writeTo(Connection connection) throws SQLException, GeneralSecurityException, OrderRefusedException {
        try {
            inspection.inspect(connection, decision, authorizer);
        } catch (OrderTamperedException e) {
            throw new OrderRefusedException(OrderRefusal.ORDER_TAMPERED, e);
        }
        if (!store.recordDecision(connection, authorizer.getUserId(), decision)) {
            throw new OrderRefusedException(OrderRefusal.ORDER_NOT_PENDING);
        }
    }
}
