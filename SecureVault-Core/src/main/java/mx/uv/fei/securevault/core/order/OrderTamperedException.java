package mx.uv.fei.securevault.core.order;


public final class OrderTamperedException extends Exception {

    private static final long serialVersionUID = 1L;
    private static final String MESSAGE_PREFIX = "Stored order failed its integrity check: ";

    private final String folio;
    private final OrderTampering tampering;

    public OrderTamperedException(String folio, OrderTampering tampering) {
        super(MESSAGE_PREFIX + tampering);
        this.folio = folio;
        this.tampering = tampering;
    }

    public OrderTamperedException(String folio, OrderTampering tampering, Throwable cause) {
        super(MESSAGE_PREFIX + tampering, cause);
        this.folio = folio;
        this.tampering = tampering;
    }

    public String getFolio() {
        return folio;
    }

    public OrderTampering getTampering() {
        return tampering;
    }
}
