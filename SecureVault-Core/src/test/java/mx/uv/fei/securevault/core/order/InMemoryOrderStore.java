package mx.uv.fei.securevault.core.order;


import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.session.SessionClaims;


final class InMemoryOrderStore implements OrderStore {

    private final Optional<RequesterAccount> account;
    private final List<Long> requesterIds = new ArrayList<>();
    private final List<SealedOrder> orders = new ArrayList<>();

    InMemoryOrderStore(Optional<RequesterAccount> account) {
        this.account = account;
    }

    @Override
    public Optional<RequesterAccount> findRequester(Connection connection, SessionClaims session) {
        return account;
    }

    @Override
    public void insert(Connection connection, long requesterId, SealedOrder order) {
        requesterIds.add(requesterId);
        orders.add(order);
    }

    List<Long> getRequesterIds() {
        return new ArrayList<>(requesterIds);
    }

    List<SealedOrder> getOrders() {
        return new ArrayList<>(orders);
    }
}
