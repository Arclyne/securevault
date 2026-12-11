package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.Username;


public final class OrderSummary {

    private final Folio folio;
    private final Username requester;
    private final Amount amount;
    private final OrderTimestamp createdAt;

    public OrderSummary(Folio folio, Username requester, Amount amount, OrderTimestamp createdAt) {
        this.folio = folio;
        this.requester = requester;
        this.amount = amount;
        this.createdAt = createdAt;
    }

    public Folio getFolio() {
        return folio;
    }

    public Username getRequester() {
        return requester;
    }

    public Amount getAmount() {
        return amount;
    }

    public OrderTimestamp getCreatedAt() {
        return createdAt;
    }
}
