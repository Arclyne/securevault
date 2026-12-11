package mx.uv.fei.securevault.client.domain;

import java.util.Collections;
import java.util.List;
import java.util.Optional;


public final class IntegrityReport {

    private static final String INTACT_STATUS = "INTACT";

    private final String chainStatus;
    private final boolean chainConsistent;
    private final Optional<Long> brokenEntryId;
    private final List<AuditedOrder> orders;

    public IntegrityReport(String chainStatus, boolean chainConsistent, Optional<Long> brokenEntryId,
                           List<AuditedOrder> orders) {
        this.chainStatus = chainStatus;
        this.chainConsistent = chainConsistent;
        this.brokenEntryId = brokenEntryId;
        this.orders = Collections.unmodifiableList(orders);
    }

    public String getChainStatus() {
        return chainStatus;
    }

    public boolean isChainConsistent() {
        return chainConsistent;
    }

    public Optional<Long> getBrokenEntryId() {
        return brokenEntryId;
    }

    public List<AuditedOrder> getOrders() {
        return orders;
    }

    public long countCorruptOrders() {
        return orders.stream().filter(order -> !order.isCorrect()).count();
    }

    public boolean isCompromised() {
        return !INTACT_STATUS.equals(chainStatus) || countCorruptOrders() > 0;
    }
}
