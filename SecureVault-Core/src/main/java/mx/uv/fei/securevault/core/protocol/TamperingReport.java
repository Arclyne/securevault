package mx.uv.fei.securevault.core.protocol;


import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.order.OrderTampering;


public final class TamperingReport {

    private final Username viewer;
    private final String folio;
    private final OrderTampering tampering;

    public TamperingReport(Username viewer, String folio, OrderTampering tampering) {
        this.viewer = viewer;
        this.folio = folio;
        this.tampering = tampering;
    }

    public Username getViewer() {
        return viewer;
    }

    public String getFolio() {
        return folio;
    }

    public OrderTampering getTampering() {
        return tampering;
    }
}
