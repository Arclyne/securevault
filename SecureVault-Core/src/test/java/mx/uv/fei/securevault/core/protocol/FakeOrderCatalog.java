package mx.uv.fei.securevault.core.protocol;


import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.order.OpenedOrder;
import mx.uv.fei.securevault.core.order.OrderCatalog;
import mx.uv.fei.securevault.core.order.OrderSummary;
import mx.uv.fei.securevault.core.order.OrderTamperedException;
import mx.uv.fei.securevault.core.order.PendingOrders;


final class FakeOrderCatalog implements OrderCatalog {

    private static final String DATABASE_DOWN_MESSAGE = "Database is down";

    private final List<OrderSummary> pending = new ArrayList<>();
    private final Map<String, OpenedOrder> orders = new HashMap<>();
    private final List<String> requestedFolios = new ArrayList<>();
    private final List<OrderTamperedException> skipped = new ArrayList<>();
    private Optional<OrderTamperedException> tampering = Optional.empty();
    private boolean databaseDown;

    void addPending(OrderSummary summary) {
        pending.add(summary);
    }

    void addOrder(OpenedOrder order) {
        orders.put(order.getOrder().getFolio().getValue(), order);
    }

    void skip(OrderTamperedException exception) {
        skipped.add(exception);
    }

    void reportTampering(OrderTamperedException exception) {
        tampering = Optional.of(exception);
    }

    void breakDatabase() {
        databaseDown = true;
    }

    @Override
    public PendingOrders pending() throws SQLException {
        failIfDatabaseDown();

        return new PendingOrders(pending, skipped);
    }

    @Override
    public Optional<OpenedOrder> find(Folio folio) throws OrderTamperedException, SQLException,
            GeneralSecurityException {
        requestedFolios.add(folio.getValue());
        if (tampering.isPresent()) {
            throw tampering.get();
        }
        failIfDatabaseDown();

        return Optional.ofNullable(orders.get(folio.getValue()));
    }

    List<String> getRequestedFolios() {
        return new ArrayList<>(requestedFolios);
    }

    private void failIfDatabaseDown() throws SQLException {
        if (databaseDown) {
            throw new SQLException(DATABASE_DOWN_MESSAGE);
        }
    }
}
