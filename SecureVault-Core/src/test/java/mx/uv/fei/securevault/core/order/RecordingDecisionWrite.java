package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;


public final class RecordingDecisionWrite implements DecisionWrite {

    private final Folio folio;
    private final Decision decision;
    private final Optional<OrderRefusal> refusal;
    private boolean written;

    public RecordingDecisionWrite(Folio folio, Decision decision, Optional<OrderRefusal> refusal) {
        this.folio = folio;
        this.decision = decision;
        this.refusal = refusal;
    }

    @Override
    public Folio getFolio() {
        return folio;
    }

    @Override
    public Decision getDecision() {
        return decision;
    }

    @Override
    public OrderTimestamp getDecidedAt() {
        return OrderTimestamp.of(TestDecisions.DECIDED_AT);
    }

    @Override
    public void writeTo(Connection connection) throws OrderRefusedException {
        if (refusal.isPresent()) {
            throw new OrderRefusedException(refusal.get());
        }
        written = true;
    }

    public boolean isWritten() {
        return written;
    }
}
