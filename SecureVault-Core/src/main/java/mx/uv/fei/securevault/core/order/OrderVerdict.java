package mx.uv.fei.securevault.core.order;


import java.util.Optional;


public final class OrderVerdict {

    private final long orderId;
    private final Optional<String> folio;
    private final Optional<OrderTampering> tampering;

    private OrderVerdict(long orderId, Optional<String> folio, Optional<OrderTampering> tampering) {
        this.orderId = orderId;
        this.folio = folio;
        this.tampering = tampering;
    }

    public static OrderVerdict correct(long orderId, String folio) {
        return new OrderVerdict(orderId, Optional.of(folio), Optional.empty());
    }

    public static OrderVerdict corrupt(long orderId, String folio, OrderTampering tampering) {
        return new OrderVerdict(orderId, Optional.of(folio), Optional.of(tampering));
    }

    public static OrderVerdict unreadable(long orderId) {
        return new OrderVerdict(orderId, Optional.empty(), Optional.of(OrderTampering.UNREADABLE_ROW));
    }

    public static OrderVerdict vanished(long orderId) {
        return new OrderVerdict(orderId, Optional.empty(), Optional.of(OrderTampering.ORDER_VANISHED));
    }

    public long getOrderId() {
        return orderId;
    }

    public Optional<String> getFolio() {
        return folio;
    }

    public Optional<OrderTampering> getTampering() {
        return tampering;
    }

    public boolean isCorrect() {
        return !tampering.isPresent();
    }
}
