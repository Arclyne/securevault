package mx.uv.fei.securevault.client.domain;


public final class PendingOrder {

    private final String folio;
    private final String requester;
    private final String amount;
    private final String createdAt;

    public PendingOrder(String folio, String requester, String amount, String createdAt) {
        this.folio = folio;
        this.requester = requester;
        this.amount = amount;
        this.createdAt = createdAt;
    }

    public String getFolio() {
        return folio;
    }

    public String getRequester() {
        return requester;
    }

    public String getAmount() {
        return amount;
    }

    public String getCreatedAt() {
        return createdAt;
    }
}
