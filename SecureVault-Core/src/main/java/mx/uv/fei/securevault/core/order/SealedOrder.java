package mx.uv.fei.securevault.core.order;


import java.util.ArrayList;
import java.util.Collections;
import java.util.List;


final class SealedOrder {

    private final SignedOrder signed;
    private final byte[] amount;
    private final byte[] beneficiary;
    private final byte[] description;
    private final List<SealedDocument> documents;

    SealedOrder(SignedOrder signed, byte[] amount, byte[] beneficiary, byte[] description,
                List<SealedDocument> documents) {
        this.signed = signed;
        this.amount = amount;
        this.beneficiary = beneficiary;
        this.description = description;
        this.documents = Collections.unmodifiableList(new ArrayList<>(documents));
    }

    SignedOrder getSigned() {
        return signed;
    }

    byte[] getAmount() {
        return amount;
    }

    byte[] getBeneficiary() {
        return beneficiary;
    }

    byte[] getDescription() {
        return description;
    }

    List<SealedDocument> getDocuments() {
        return documents;
    }
}
