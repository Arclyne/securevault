package mx.uv.fei.securevault.core.order;


import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.Supplier;

import javax.crypto.AEADBadTagException;

import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.DocumentIndex;
import mx.uv.fei.securevault.core.domain.DocumentName;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocument;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.FieldLocation;
import mx.uv.fei.securevault.core.security.PublicKeyReader;
import mx.uv.fei.securevault.core.security.SignatureVerifier;


final class OrderOpener {

    public static final String ENCODED_FOLIO_PREFIX = "base64:";
    private static final Base64.Encoder ENCODER = Base64.getEncoder();
    private final FieldCipher cipher;
    private final SignatureVerifier verifier;

    OrderOpener(FieldCipher cipher, SignatureVerifier verifier) {
        this.cipher = cipher;
        this.verifier = verifier;
    }

    OrderSummary openSummary(StoredSummary stored) throws OrderTamperedException, GeneralSecurityException {
        Folio folio = folioOf(stored.getFolio());
        String folioValue = folio.getValue();
        String amount = decryptText(folioValue, stored.getAmount(), OrderFieldLocations.amount(folio));
        OrderSummary summary = valid(folioValue, () -> new OrderSummary(folio, Username.of(stored.getRequester()),
                Amount.of(amount), OrderTimestamp.at(stored.getCreatedAt())));
        requireStoredAsIs(folioValue, amount, summary.getAmount().getValue());

        return summary;
    }

    OpenedOrder open(StoredOrder stored) throws OrderTamperedException, GeneralSecurityException {
        Folio folio = folioOf(stored.getFolio());
        String folioValue = folio.getValue();
        NewOrder order = orderOf(folio, stored);
        OrderSignature signature = valid(folioValue, () -> OrderSignature.of(stored.getSignature()));
        OrderStatus status = OrderStatus.fromDatabaseValue(stored.getStatus()).orElseThrow(
                () -> new OrderTamperedException(folioValue, OrderTampering.INVALID_VALUE));
        byte[] requesterKey = stored.getRequesterKey().orElseThrow(
                () -> new OrderTamperedException(folioValue, OrderTampering.REQUESTER_KEY_UNAVAILABLE));
        requireSignedBy(requesterKey, order, signature);

        return new OpenedOrder(order, valid(folioValue, () -> Username.of(stored.getRequester())), status,
                signature, requesterKey);
    }

    private NewOrder orderOf(Folio folio, StoredOrder stored) throws OrderTamperedException, GeneralSecurityException {
        String folioValue = folio.getValue();
        String amount = decryptText(folioValue, stored.getAmount(), OrderFieldLocations.amount(folio));
        String beneficiary = decryptText(folioValue, stored.getBeneficiary(), OrderFieldLocations.beneficiary(folio));
        String description = decryptText(folioValue, stored.getDescription(),
                OrderFieldLocations.description(folio));
        SupportingDocuments documents = openDocuments(folio, stored.getDocuments());
        NewOrder order = valid(folioValue, () -> new NewOrder(folio, Amount.of(amount), Beneficiary.of(beneficiary),
                Description.of(description), OrderTimestamp.at(stored.getCreatedAt()), documents));
        requireStoredAsIs(folioValue, amount, order.getAmount().getValue());
        requireStoredAsIs(folioValue, beneficiary, order.getBeneficiary().getValue());
        requireStoredAsIs(folioValue, description, order.getDescription().getValue());

        return order;
    }

    private SupportingDocuments openDocuments(Folio folio, List<StoredDocument> stored)
            throws OrderTamperedException, GeneralSecurityException {
        if (stored.isEmpty()) {
            throw new OrderTamperedException(folio.getValue(), OrderTampering.DOCUMENT_SEQUENCE);
        }
        List<SupportingDocument> documents = new ArrayList<>();
        int expectedIndex = DocumentIndex.FIRST;
        for (StoredDocument document : stored) {
            if (document.getIndex() != expectedIndex) {
                throw new OrderTamperedException(folio.getValue(), OrderTampering.DOCUMENT_SEQUENCE);
            }
            documents.add(openDocument(folio, document));
            expectedIndex++;
        }

        return valid(folio.getValue(), () -> SupportingDocuments.of(documents));
    }

    private SupportingDocument openDocument(Folio folio, StoredDocument stored)
            throws OrderTamperedException, GeneralSecurityException {
        String folioValue = folio.getValue();
        DocumentIndex index = valid(folioValue, () -> DocumentIndex.of(stored.getIndex()));
        String name = decryptText(folioValue, stored.getName(), OrderFieldLocations.documentName(folio, index));
        byte[] content = decrypt(folioValue, stored.getContent(), OrderFieldLocations.documentContent(folio, index));
        SupportingDocument document = valid(folioValue, () -> SupportingDocument.of(DocumentName.of(name), content));
        if (!document.getHash().getValue().equals(stored.getHash())) {
            throw new OrderTamperedException(folioValue, OrderTampering.DOCUMENT_HASH_MISMATCH);
        }

        return document;
    }

    private void requireSignedBy(byte[] requesterKey, NewOrder order, OrderSignature signature)
            throws OrderTamperedException, GeneralSecurityException {
        String folioValue = order.getFolio().getValue();
        PublicKey key = readKey(folioValue, requesterKey);
        if (!verifier.verify(key, SignedOrderContent.of(order), signature)) {
            throw new OrderTamperedException(folioValue, OrderTampering.INVALID_SIGNATURE);
        }
    }

    private static PublicKey readKey(String folioValue, byte[] requesterKey) throws OrderTamperedException {
        PublicKey key;
        try {
            key = PublicKeyReader.read(requesterKey);
        } catch (GeneralSecurityException e) {
            throw new OrderTamperedException(folioValue, OrderTampering.REQUESTER_KEY_UNAVAILABLE, e);
        }

        return key;
    }

    private String decryptText(String folioValue, byte[] sealed, FieldLocation location)
            throws OrderTamperedException, GeneralSecurityException {
        return new String(decrypt(folioValue, sealed, location), StandardCharsets.UTF_8);
    }

    private byte[] decrypt(String folioValue, byte[] sealed, FieldLocation location)
            throws OrderTamperedException, GeneralSecurityException {
        byte[] plaintext;
        try {
            plaintext = cipher.decrypt(sealed, location);
        } catch (AEADBadTagException e) {
            throw new OrderTamperedException(folioValue, OrderTampering.UNREADABLE_FIELD, e);
        }

        return plaintext;
    }

    private static Folio folioOf(String stored) throws OrderTamperedException {
        Folio folio;
        try {
            folio = Folio.of(stored);
        } catch (IllegalArgumentException e) {
            String encoded = ENCODER.encodeToString(String.valueOf(stored).getBytes(StandardCharsets.UTF_8));
            throw new OrderTamperedException(ENCODED_FOLIO_PREFIX + encoded, OrderTampering.INVALID_VALUE, e);
        }

        return folio;
    }

    private static void requireStoredAsIs(String folioValue, String stored, String canonical)
            throws OrderTamperedException {
        if (!stored.equals(canonical)) {
            throw new OrderTamperedException(folioValue, OrderTampering.INVALID_VALUE);
        }
    }

    private static <T> T valid(String folioValue, Supplier<T> construction) throws OrderTamperedException {
        T value;
        try {
            value = construction.get();
        } catch (IllegalArgumentException e) {
            throw new OrderTamperedException(folioValue, OrderTampering.INVALID_VALUE, e);
        }

        return value;
    }
}
