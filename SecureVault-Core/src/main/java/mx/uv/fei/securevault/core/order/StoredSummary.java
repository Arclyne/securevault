package mx.uv.fei.securevault.core.order;


import java.time.Instant;


final class StoredSummary {

    private final String folio;
    private final String requester;
    private final byte[] amount;
    private final Instant createdAt;

    StoredSummary(String folio, String requester, byte[] amount, Instant createdAt) {
        this.folio = folio;
        this.requester = requester;
        this.amount = amount;
        this.createdAt = createdAt;
    }

    String getFolio() {
        return folio;
    }

    String getRequester() {
        return requester;
    }

    byte[] getAmount() {
        return amount;
    }

    Instant getCreatedAt() {
        return createdAt;
    }
}
