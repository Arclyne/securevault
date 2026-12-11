package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.OrderRefusal;


public final class OrderRejection {

    private final Username username;
    private final Folio folio;
    private final OrderRefusal reason;

    public OrderRejection(Username username, Folio folio, OrderRefusal reason) {
        this.username = username;
        this.folio = folio;
        this.reason = reason;
    }

    public Username getUsername() {
        return username;
    }

    public Folio getFolio() {
        return folio;
    }

    public OrderRefusal getReason() {
        return reason;
    }
}
