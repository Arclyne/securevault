package mx.uv.fei.securevault.core.order;


import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;


final class StoredOrder {

    private final StoredSummary summary;
    private final Optional<byte[]> requesterKey;
    private final byte[] beneficiary;
    private final byte[] description;
    private final byte[] signature;
    private final String status;
    private final List<StoredDocument> documents;

    StoredOrder(StoredSummary summary, Optional<byte[]> requesterKey, byte[] beneficiary, byte[] description,
                byte[] signature, String status, List<StoredDocument> documents) {
        this.summary = summary;
        this.requesterKey = requesterKey;
        this.beneficiary = beneficiary;
        this.description = description;
        this.signature = signature;
        this.status = status;
        this.documents = Collections.unmodifiableList(new ArrayList<>(documents));
    }

    String getFolio() {
        return summary.getFolio();
    }

    String getRequester() {
        return summary.getRequester();
    }

    byte[] getAmount() {
        return summary.getAmount();
    }

    Instant getCreatedAt() {
        return summary.getCreatedAt();
    }

    Optional<byte[]> getRequesterKey() {
        return requesterKey;
    }

    byte[] getBeneficiary() {
        return beneficiary;
    }

    byte[] getDescription() {
        return description;
    }

    byte[] getSignature() {
        return signature;
    }

    String getStatus() {
        return status;
    }

    List<StoredDocument> getDocuments() {
        return documents;
    }
}
