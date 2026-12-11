package mx.uv.fei.securevault.client.controller;

import mx.uv.fei.securevault.client.domain.OrderContent;


final class UnconfirmedOrder {

    private final OrderContent content;
    private final byte[] signature;
    private final boolean retry;

    UnconfirmedOrder(OrderContent content, byte[] signature, boolean retry) {
        this.content = content;
        this.signature = signature.clone();
        this.retry = retry;
    }

    OrderContent getContent() {
        return content;
    }

    byte[] getSignature() {
        return signature.clone();
    }

    boolean isRetry() {
        return retry;
    }
}
