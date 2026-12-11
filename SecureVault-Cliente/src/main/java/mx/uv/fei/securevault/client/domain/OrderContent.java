package mx.uv.fei.securevault.client.domain;

import mx.uv.fei.securevault.client.crypto.Sha256Hasher;


public final class OrderContent {

    private static final String SEPARATOR = "|";

    private final String folio;
    private final Amount amount;
    private final Beneficiary beneficiary;
    private final Description description;
    private final SupportingDocument document;

    public OrderContent(String folio, Amount amount, Beneficiary beneficiary, Description description,
            SupportingDocument document) {
        this.folio = folio;
        this.amount = amount;
        this.beneficiary = beneficiary;
        this.description = description;
        this.document = document;
    }

    public String toSignedText() {
        return folio + SEPARATOR
                + getAmountText() + SEPARATOR
                + beneficiary.getValue() + SEPARATOR
                + description.getValue() + SEPARATOR
                + Sha256Hasher.hashToHex(document.getContent());
    }

    public String getFolio() {
        return folio;
    }

    public String getAmountText() {
        return amount.getValue().toPlainString();
    }

    public String getBeneficiary() {
        return beneficiary.getValue();
    }

    public String getDescription() {
        return description.getValue();
    }

    public SupportingDocument getDocument() {
        return document;
    }
}
