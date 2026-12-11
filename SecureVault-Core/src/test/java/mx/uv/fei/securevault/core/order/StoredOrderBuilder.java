package mx.uv.fei.securevault.core.order;


import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.TestSecretKeys;


final class StoredOrderBuilder {

    private String folio;
    private String requester;
    private byte[] amount;
    private Instant createdAt;
    private Optional<byte[]> requesterKey;
    private byte[] beneficiary;
    private byte[] description;
    private byte[] signature;
    private String status;
    private List<StoredDocument> documents;

    private StoredOrderBuilder(SealedOrder sealed, byte[] key) {
        NewOrder order = sealed.getSigned().getOrder();
        folio = order.getFolio().getValue();
        requester = TestOrders.REQUESTER;
        amount = sealed.getAmount();
        createdAt = order.getCreatedAt().getInstant();
        requesterKey = Optional.of(key);
        beneficiary = sealed.getBeneficiary();
        description = sealed.getDescription();
        signature = sealed.getSigned().getSignature().getBytes();
        status = OrderStatus.PENDING.getDatabaseValue();
        documents = new ArrayList<>();
        for (SealedDocument document : sealed.getDocuments()) {
            documents.add(new StoredDocument(document.getIndex().getValue(), document.getName(),
                    document.getHash().getValue(), document.getContent()));
        }
    }

    static StoredOrderBuilder fixedVector() throws Exception {
        return of(TestOrders.fixedVector());
    }

    static StoredOrderBuilder of(SignedOrder signed) throws Exception {
        SealedOrder sealed = new OrderSealer(new FieldCipher(TestSecretKeys.dataKey())).seal(signed);

        return new StoredOrderBuilder(sealed, TestOrders.certificateKey().getEncoded());
    }

    StoredOrderBuilder withFolio(String value) {
        folio = value;

        return this;
    }

    StoredOrderBuilder withRequester(String value) {
        requester = value;

        return this;
    }

    StoredOrderBuilder withAmount(byte[] value) {
        amount = value;

        return this;
    }

    StoredOrderBuilder withRequesterKey(Optional<byte[]> value) {
        requesterKey = value;

        return this;
    }

    StoredOrderBuilder withCreatedAt(Instant value) {
        createdAt = value;

        return this;
    }

    StoredOrderBuilder withDescription(byte[] value) {
        description = value;

        return this;
    }

    StoredOrderBuilder withBeneficiary(byte[] value) {
        beneficiary = value;

        return this;
    }

    StoredOrderBuilder withSignature(byte[] value) {
        signature = value;

        return this;
    }

    StoredOrderBuilder withStatus(OrderStatus value) {
        status = value.getDatabaseValue();

        return this;
    }

    StoredOrderBuilder withStatusValue(String value) {
        status = value;

        return this;
    }

    StoredOrderBuilder withDocuments(List<StoredDocument> value) {
        documents = new ArrayList<>(value);

        return this;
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

    byte[] getSignature() {
        return signature;
    }

    List<StoredDocument> getDocuments() {
        return new ArrayList<>(documents);
    }

    StoredSummary buildSummary() {
        return new StoredSummary(folio, requester, amount, createdAt);
    }

    StoredOrder build() {
        return new StoredOrder(buildSummary(), requesterKey, beneficiary, description, signature, status, documents);
    }
}
