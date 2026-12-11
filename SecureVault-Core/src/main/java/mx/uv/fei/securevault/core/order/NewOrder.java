package mx.uv.fei.securevault.core.order;


import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;


public final class NewOrder {

    private static final String MISSING_FIELD_MESSAGE = "A new order needs every field";

    private final Folio folio;
    private final Amount amount;
    private final Beneficiary beneficiary;
    private final Description description;
    private final OrderTimestamp createdAt;
    private final SupportingDocuments documents;

    public NewOrder(Folio folio, Amount amount, Beneficiary beneficiary, Description description,
                    OrderTimestamp createdAt, SupportingDocuments documents) {
        this.folio = required(folio);
        this.amount = required(amount);
        this.beneficiary = required(beneficiary);
        this.description = required(description);
        this.createdAt = required(createdAt);
        this.documents = required(documents);
    }

    private static <T> T required(T value) {
        if (value == null) {
            throw new IllegalArgumentException(MISSING_FIELD_MESSAGE);
        }

        return value;
    }

    public Folio getFolio() {
        return folio;
    }

    public Amount getAmount() {
        return amount;
    }

    public Beneficiary getBeneficiary() {
        return beneficiary;
    }

    public Description getDescription() {
        return description;
    }

    public OrderTimestamp getCreatedAt() {
        return createdAt;
    }

    public SupportingDocuments getDocuments() {
        return documents;
    }
}
