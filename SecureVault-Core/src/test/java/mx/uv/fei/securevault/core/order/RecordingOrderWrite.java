package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;


public final class RecordingOrderWrite implements OrderWrite {

    private final Folio folio;
    private final Optional<OrderRefusal> refusal;
    private boolean written;

    public RecordingOrderWrite(Folio folio, Optional<OrderRefusal> refusal) {
        this.folio = folio;
        this.refusal = refusal;
    }

    @Override
    public Folio getFolio() {
        return folio;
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
