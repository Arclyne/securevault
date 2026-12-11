package mx.uv.fei.securevault.core.order;


public final class OrderRefusedException extends Exception {

    private static final long serialVersionUID = 1L;
    private static final String MESSAGE_PREFIX = "Order refused: ";

    private final OrderRefusal refusal;

    public OrderRefusedException(OrderRefusal refusal) {
        super(MESSAGE_PREFIX + refusal);
        this.refusal = refusal;
    }

    public OrderRefusedException(OrderRefusal refusal, Throwable cause) {
        super(MESSAGE_PREFIX + refusal, cause);
        this.refusal = refusal;
    }

    public OrderRefusal getRefusal() {
        return refusal;
    }
}
