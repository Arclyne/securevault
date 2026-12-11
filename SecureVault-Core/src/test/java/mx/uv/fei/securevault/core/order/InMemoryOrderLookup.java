package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;


final class InMemoryOrderLookup implements OrderLookup {

    private static final String DATABASE_DOWN_MESSAGE = "Database is down";
    private final List<StoredSummary> pending = new ArrayList<>();
    private final Map<String, StoredOrder> orders = new HashMap<>();
    private final List<Integer> requestedLimits = new ArrayList<>();
    private final List<String> requestedFolios = new ArrayList<>();
    private boolean databaseDown;

    void addPending(StoredSummary summary) {
        pending.add(summary);
    }

    void addOrder(StoredOrder order) {
        orders.put(order.getFolio(), order);
    }

    void removeAll() {
        orders.clear();
    }

    void breakDatabase() {
        databaseDown = true;
    }

    @Override
    public List<StoredSummary> findPending(Connection connection, int limit) throws SQLException {
        requestedLimits.add(limit);
        failIfDown();

        return new ArrayList<>(pending);
    }

    @Override
    public Optional<StoredOrder> findByFolio(Connection connection, Folio folio) throws SQLException {
        requestedFolios.add(folio.getValue());
        failIfDown();

        return Optional.ofNullable(orders.get(folio.getValue()));
    }

    List<Integer> getRequestedLimits() {
        return new ArrayList<>(requestedLimits);
    }

    List<String> getRequestedFolios() {
        return new ArrayList<>(requestedFolios);
    }

    private void failIfDown() throws SQLException {
        if (databaseDown) {
            throw new SQLException(DATABASE_DOWN_MESSAGE);
        }
    }
}
