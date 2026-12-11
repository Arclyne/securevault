package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.OrderSignature;


public final class SignedOrder {

    private static final String MISSING_PART_MESSAGE = "A signed order needs the order and its signature";

    private final NewOrder order;
    private final OrderSignature signature;

    public SignedOrder(NewOrder order, OrderSignature signature) {
        if (order == null || signature == null) {
            throw new IllegalArgumentException(MISSING_PART_MESSAGE);
        }
        this.order = order;
        this.signature = signature;
    }

    public NewOrder getOrder() {
        return order;
    }

    public OrderSignature getSignature() {
        return signature;
    }
}
