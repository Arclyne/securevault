package mx.uv.fei.securevault.client.domain;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.StringJoiner;


public final class OrderDetail {

    public static final String PENDING_STATUS = "PENDIENTE";
    private static final String SEPARATOR = "|";

    private final String folio;
    private final String requester;
    private final String status;
    private final String amount;
    private final String beneficiary;
    private final String description;
    private final String createdAt;
    private final List<ReceivedDocument> documents;
    private final byte[] requesterSignature;
    private final byte[] requesterPublicKey;

    public OrderDetail(String folio, String requester, String status, String amount, String beneficiary,
            String description, String createdAt, List<ReceivedDocument> documents, byte[] requesterSignature,
            byte[] requesterPublicKey) {
        this.folio = folio;
        this.requester = requester;
        this.status = status;
        this.amount = amount;
        this.beneficiary = beneficiary;
        this.description = description;
        this.createdAt = createdAt;
        this.documents = Collections.unmodifiableList(new ArrayList<>(documents));
        this.requesterSignature = Arrays.copyOf(requesterSignature, requesterSignature.length);
        this.requesterPublicKey = Arrays.copyOf(requesterPublicKey, requesterPublicKey.length);
    }

    public String toSignedOrderText() {
        StringJoiner text = new StringJoiner(SEPARATOR);
        text.add(folio);
        text.add(amount);
        text.add(beneficiary);
        text.add(description);
        for (ReceivedDocument document : documents) {
            text.add(document.getHash());
        }

        return text.toString();
    }

    public String toSignedDecisionText(Decision decision, String decidedAt) {
        StringJoiner text = new StringJoiner(SEPARATOR);
        text.add(requester);
        text.add(toSignedOrderText());
        text.add(decision.getProtocolValue());
        text.add(decidedAt);

        return text.toString();
    }

    public boolean isPending() {
        return PENDING_STATUS.equals(status);
    }

    public String getFolio() {
        return folio;
    }

    public String getRequester() {
        return requester;
    }

    public String getStatus() {
        return status;
    }

    public String getAmount() {
        return amount;
    }

    public String getBeneficiary() {
        return beneficiary;
    }

    public String getDescription() {
        return description;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public List<ReceivedDocument> getDocuments() {
        return documents;
    }

    public byte[] getRequesterSignature() {
        return Arrays.copyOf(requesterSignature, requesterSignature.length);
    }

    public byte[] getRequesterPublicKey() {
        return Arrays.copyOf(requesterPublicKey, requesterPublicKey.length);
    }
}
