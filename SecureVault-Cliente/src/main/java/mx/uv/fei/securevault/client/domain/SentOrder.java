package mx.uv.fei.securevault.client.domain;


public final class SentOrder {

    private final String folio;
    private final String amount;
    private final String beneficiary;
    private final String sentAt;

    public SentOrder(String folio, String amount, String beneficiary, String sentAt) {
        this.folio = folio;
        this.amount = amount;
        this.beneficiary = beneficiary;
        this.sentAt = sentAt;
    }

    public String getFolio() {
        return folio;
    }

    public String getAmount() {
        return amount;
    }

    public String getBeneficiary() {
        return beneficiary;
    }

    public String getSentAt() {
        return sentAt;
    }
}
