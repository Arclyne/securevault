package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.Username;


public final class OpenedOrder {

    private final NewOrder order;
    private final Username requester;
    private final OrderStatus status;
    private final OrderSignature signature;
    private final byte[] requesterKey;

    public OpenedOrder(NewOrder order, Username requester, OrderStatus status, OrderSignature signature,
                       byte[] requesterKey) {
        this.order = order;
        this.requester = requester;
        this.status = status;
        this.signature = signature;
        this.requesterKey = requesterKey.clone();
    }

    public NewOrder getOrder() {
        return order;
    }

    public Username getRequester() {
        return requester;
    }

    public OrderStatus getStatus() {
        return status;
    }

    public OrderSignature getSignature() {
        return signature;
    }

    public byte[] getRequesterKey() {
        return requesterKey.clone();
    }
}
