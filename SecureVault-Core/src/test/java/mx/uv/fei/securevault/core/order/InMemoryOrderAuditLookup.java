package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;


final class InMemoryOrderAuditLookup implements OrderAuditLookup {

    private static final String UNREADABLE_MESSAGE = "Invalid DATETIME value";

    private final Map<Long, AuditedOrder> orders = new LinkedHashMap<>();
    private final Set<Long> unreadable = new HashSet<>();
    private final Set<Long> vanished = new HashSet<>();

    void addOrder(long orderId, AuditedOrder order) {
        orders.put(orderId, order);
    }

    void makeUnreadable(long orderId) {
        unreadable.add(orderId);
    }

    void removeAfterListing(long orderId) {
        vanished.add(orderId);
    }

    @Override
    public List<Long> findOrderIds(Connection connection) {
        return new ArrayList<>(orders.keySet());
    }

    @Override
    public Optional<AuditedOrder> findForAudit(Connection connection, long orderId) throws SQLException {
        if (unreadable.contains(orderId)) {
            throw new SQLException(UNREADABLE_MESSAGE);
        }
        Optional<AuditedOrder> order = Optional.ofNullable(orders.get(orderId));
        if (vanished.contains(orderId)) {
            order = Optional.empty();
        }

        return order;
    }
}
