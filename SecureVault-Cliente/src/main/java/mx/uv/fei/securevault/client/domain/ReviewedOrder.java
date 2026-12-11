package mx.uv.fei.securevault.client.domain;

import mx.uv.fei.securevault.client.crypto.SignatureVerdict;


public final class ReviewedOrder {

    private final OrderDetail order;
    private final SignatureVerdict verdict;

    public ReviewedOrder(OrderDetail order, SignatureVerdict verdict) {
        this.order = order;
        this.verdict = verdict;
    }

    public boolean isTrusted() {
        return verdict == SignatureVerdict.VALID;
    }

    public boolean isDecidable() {
        return isTrusted() && order.isPending();
    }

    public OrderDetail getOrder() {
        return order;
    }

    public SignatureVerdict getVerdict() {
        return verdict;
    }
}
