package mx.uv.fei.securevault.core.order;


import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.data.DatabaseConnectionFactory;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;


public final class OrderReader implements OrderCatalog {

    public static final int MAX_PENDING_ORDERS = 100;

    private final ConnectionSource connections;
    private final OrderLookup lookup;
    private final OrderOpener opener;

    public OrderReader(DatabaseConnectionFactory connectionFactory, FieldCipher cipher, SignatureVerifier verifier) {
        this(connectionFactory::open, new StoredOrderRepository(), new OrderOpener(cipher, verifier));
    }

    OrderReader(ConnectionSource connections, OrderLookup lookup, OrderOpener opener) {
        this.connections = connections;
        this.lookup = lookup;
        this.opener = opener;
    }

    @Override
    public PendingOrders pending() throws SQLException, GeneralSecurityException {
        List<StoredSummary> stored;
        try (Connection connection = connections.open()) {
            stored = lookup.findPending(connection, MAX_PENDING_ORDERS);
        }
        List<OrderSummary> summaries = new ArrayList<>();
        List<OrderTamperedException> skipped = new ArrayList<>();
        for (StoredSummary summary : stored) {
            try {
                summaries.add(opener.openSummary(summary));
            } catch (OrderTamperedException e) {
                skipped.add(e);
            }
        }

        return new PendingOrders(summaries, skipped);
    }

    @Override
    public Optional<OpenedOrder> find(Folio folio) throws OrderTamperedException, SQLException,
            GeneralSecurityException {
        Optional<StoredOrder> stored;
        try (Connection connection = connections.open()) {
            stored = lookup.findByFolio(connection, folio);
        }
        Optional<OpenedOrder> opened = Optional.empty();
        if (stored.isPresent()) {
            opened = Optional.of(opener.open(stored.get()));
        }

        return opened;
    }
}
