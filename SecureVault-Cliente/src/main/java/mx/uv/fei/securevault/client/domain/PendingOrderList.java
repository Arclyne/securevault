package mx.uv.fei.securevault.client.domain;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;


public final class PendingOrderList {

    private final List<PendingOrder> orders;
    private final int skipped;

    public PendingOrderList(List<PendingOrder> orders, int skipped) {
        this.orders = Collections.unmodifiableList(new ArrayList<>(orders));
        this.skipped = skipped;
    }

    public List<PendingOrder> getOrders() {
        return orders;
    }

    public int getSkipped() {
        return skipped;
    }
}
