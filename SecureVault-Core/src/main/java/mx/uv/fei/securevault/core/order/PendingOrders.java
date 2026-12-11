package mx.uv.fei.securevault.core.order;


import java.util.ArrayList;
import java.util.Collections;
import java.util.List;


public final class PendingOrders {

    private final List<OrderSummary> summaries;
    private final List<OrderTamperedException> skipped;

    public PendingOrders(List<OrderSummary> summaries, List<OrderTamperedException> skipped) {
        this.summaries = Collections.unmodifiableList(new ArrayList<>(summaries));
        this.skipped = Collections.unmodifiableList(new ArrayList<>(skipped));
    }

    public List<OrderSummary> getSummaries() {
        return summaries;
    }

    public List<OrderTamperedException> getSkipped() {
        return skipped;
    }
}
