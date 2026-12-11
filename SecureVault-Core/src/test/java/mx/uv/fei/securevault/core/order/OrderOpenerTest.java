package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.FieldLocation;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderOpenerTest {

    private static final String OTHER_FOLIO = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private static final String INVALID_FOLIO = "not-a-folio";
    private static final String INVALID_REQUESTER = "Operador 1";
    private static final String OTHER_REQUESTER = "operador2";
    private static final int FIRST_INDEX = 1;
    private static final int SECOND_INDEX = 2;
    private static final String INVALID_AMOUNT = "0";
    private static final String OTHER_AMOUNT = "2500.00";
    private static final String DECOMPOSED_BENEFICIARY = "Jose\u0301 Pe\u0301rez";
    private static final String WINDOWS_DESCRIPTION = "Pago de factura 12\r\nmarzo";
    private static final String UNKNOWN_STATUS = "ANULADA";
    private static final String MOVED_CREATED_AT = "2026-12-12T09:30:00.000Z";
    private static final int TWO_DOCUMENTS = 2;
    private static final Folio FOLIO = Folio.of(TestOrders.FOLIO);
    private static final int LAST_BIT = 1;
    private static final byte[] MALFORMED_KEY = {0x30, 0x03, 0x02, 0x01, 0x00};

    private OrderOpener opener;
    private StoredOrderBuilder fixed;

    @BeforeEach
    public void createOpener() throws Exception {
        opener = new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier());
        fixed = StoredOrderBuilder.fixedVector();
    }

    @Test
    public void open_FixedVector_ReturnsFolio() throws Exception {
        assertEquals(TestOrders.FOLIO, opener.open(fixed.build()).getOrder().getFolio().getValue());
    }

    @Test
    public void open_FixedVector_ReturnsAmount() throws Exception {
        assertEquals(Amount.of(TestOrders.AMOUNT).getValue(),
                opener.open(fixed.build()).getOrder().getAmount().getValue());
    }

    @Test
    public void open_FixedVector_ReturnsBeneficiary() throws Exception {
        assertEquals(TestOrders.BENEFICIARY, opener.open(fixed.build()).getOrder().getBeneficiary().getValue());
    }

    @Test
    public void open_FixedVector_ReturnsDescription() throws Exception {
        assertEquals(TestOrders.DESCRIPTION, opener.open(fixed.build()).getOrder().getDescription().getValue());
    }

    @Test
    public void open_FixedVector_ReturnsCreatedAt() throws Exception {
        assertEquals(TestOrders.CREATED_AT, opener.open(fixed.build()).getOrder().getCreatedAt().getValue());
    }

    @Test
    public void open_FixedVector_ReturnsDocumentContent() throws Exception {
        OpenedOrder opened = opener.open(fixed.build());

        assertArrayEquals(TestDocuments.pdfContent(), opened.getOrder().getDocuments().asList().get(0).getContent());
    }

    @Test
    public void open_FixedVector_ReturnsRequester() throws Exception {
        assertEquals(TestOrders.REQUESTER, opener.open(fixed.build()).getRequester().getValue());
    }

    @Test
    public void open_OtherRequester_ReturnsThatRequester() throws Exception {
        StoredOrder stored = fixed.withRequester(OTHER_REQUESTER).build();

        assertEquals(OTHER_REQUESTER, opener.open(stored).getRequester().getValue());
    }

    @Test
    public void open_FixedVector_ReturnsStatus() throws Exception {
        assertEquals(OrderStatus.PENDING, opener.open(fixed.build()).getStatus());
    }

    @Test
    public void open_ApprovedOrder_ReturnsApprovedStatus() throws Exception {
        assertEquals(OrderStatus.APPROVED, opener.open(fixed.withStatus(OrderStatus.APPROVED).build()).getStatus());
    }

    @Test
    public void open_FixedVector_ReturnsSignature() throws Exception {
        assertArrayEquals(TestOrders.fixedSignature().getBytes(), opener.open(fixed.build()).getSignature().getBytes());
    }

    @Test
    public void open_FixedVector_ReturnsRequesterKey() throws Exception {
        assertArrayEquals(TestOrders.certificateKey().getEncoded(), opener.open(fixed.build()).getRequesterKey());
    }

    @Test
    public void open_AmountOfOtherFolio_ReportsUnreadableField() throws Exception {
        byte[] otherAmount = StoredOrderBuilder.of(signedWithFolio(OTHER_FOLIO)).getAmount();

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD), tamperingOf(fixed.withAmount(otherAmount).build()));
    }

    @Test
    public void open_FlippedBeneficiaryBit_ReportsUnreadableField() throws Exception {
        StoredOrder stored = fixed.withBeneficiary(flipped(fixed.getBeneficiary())).build();

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD), tamperingOf(stored));
    }

    @Test
    public void open_DescriptionInBeneficiaryColumn_ReportsUnreadableField() throws Exception {
        StoredOrder stored = fixed.withBeneficiary(fixed.getDescription()).build();

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD), tamperingOf(stored));
    }

    @Test
    public void open_FlippedDocumentContent_ReportsUnreadableField() throws Exception {
        StoredDocument document = fixed.getDocuments().get(0);
        StoredDocument changed = new StoredDocument(document.getIndex(), document.getName(), document.getHash(),
                flipped(document.getContent()));

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD), tamperingOf(withOnly(changed)));
    }

    @Test
    public void open_FlippedDocumentName_ReportsUnreadableField() throws Exception {
        StoredDocument document = fixed.getDocuments().get(0);
        StoredDocument changed = new StoredDocument(document.getIndex(), flipped(document.getName()),
                document.getHash(), document.getContent());

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD), tamperingOf(withOnly(changed)));
    }

    @Test
    public void open_DocumentsSwapped_ReportsUnreadableField() throws Exception {
        List<StoredDocument> documents = StoredOrderBuilder.of(signedWithTwoDocuments()).getDocuments();
        StoredDocument first = documents.get(0);
        StoredDocument second = documents.get(1);
        List<StoredDocument> swapped = Arrays.asList(
                new StoredDocument(FIRST_INDEX, second.getName(), second.getHash(), second.getContent()),
                new StoredDocument(SECOND_INDEX, first.getName(), first.getHash(), first.getContent()));

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD), tamperingOf(fixed.withDocuments(swapped).build()));
    }

    @Test
    public void open_ChangedDocumentHash_ReportsHashMismatch() throws Exception {
        StoredDocument document = fixed.getDocuments().get(0);
        StoredDocument changed = new StoredDocument(document.getIndex(), document.getName(),
                TestDocuments.png().getHash().getValue(), document.getContent());

        assertEquals(Optional.of(OrderTampering.DOCUMENT_HASH_MISMATCH), tamperingOf(withOnly(changed)));
    }

    @Test
    public void open_OnlySecondDocument_ReportsDocumentSequence() throws Exception {
        StoredDocument document = fixed.getDocuments().get(0);
        StoredDocument moved = new StoredDocument(SECOND_INDEX, document.getName(), document.getHash(),
                document.getContent());

        assertEquals(Optional.of(OrderTampering.DOCUMENT_SEQUENCE), tamperingOf(withOnly(moved)));
    }

    @Test
    public void open_NoDocuments_ReportsDocumentSequence() throws Exception {
        StoredOrder stored = fixed.withDocuments(Collections.emptyList()).build();

        assertEquals(Optional.of(OrderTampering.DOCUMENT_SEQUENCE), tamperingOf(stored));
    }

    @Test
    public void open_ExtraDocumentAppended_ReportsInvalidSignature() throws Exception {
        List<StoredDocument> documents = fixed.getDocuments();
        documents.add(StoredOrderBuilder.of(signedWithTwoDocuments()).getDocuments().get(1));
        StoredOrder stored = fixed.withDocuments(documents).build();

        assertEquals(Optional.of(OrderTampering.INVALID_SIGNATURE), tamperingOf(stored));
    }

    @Test
    public void open_FlippedSignature_ReportsInvalidSignature() throws Exception {
        StoredOrder stored = fixed.withSignature(flipped(fixed.getSignature())).build();

        assertEquals(Optional.of(OrderTampering.INVALID_SIGNATURE), tamperingOf(stored));
    }

    @Test
    public void open_OtherRequesterKey_ReportsInvalidSignature() throws Exception {
        StoredOrder stored = fixed.withRequesterKey(Optional.of(otherKey())).build();

        assertEquals(Optional.of(OrderTampering.INVALID_SIGNATURE), tamperingOf(stored));
    }

    @Test
    public void open_RequesterWithoutKey_ReportsKeyUnavailable() throws Exception {
        StoredOrder stored = fixed.withRequesterKey(Optional.empty()).build();

        assertEquals(Optional.of(OrderTampering.REQUESTER_KEY_UNAVAILABLE), tamperingOf(stored));
    }

    @Test
    public void open_MalformedRequesterKey_ReportsKeyUnavailable() throws Exception {
        StoredOrder stored = fixed.withRequesterKey(Optional.of(MALFORMED_KEY)).build();

        assertEquals(Optional.of(OrderTampering.REQUESTER_KEY_UNAVAILABLE), tamperingOf(stored));
    }

    @Test
    public void open_TwoSignedDocuments_ReturnsBoth() throws Exception {
        StoredOrder stored = requesterSigned(TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png()))
                .build();

        assertEquals(TWO_DOCUMENTS, opener.open(stored).getOrder().getDocuments().asList().size());
    }

    @Test
    public void open_SecondDocumentRemoved_ReportsInvalidSignature() throws Exception {
        StoredOrderBuilder signed = requesterSigned(TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png()));
        StoredOrder stored = signed.withDocuments(Collections.singletonList(signed.getDocuments().get(0))).build();

        assertEquals(Optional.of(OrderTampering.INVALID_SIGNATURE), tamperingOf(stored));
    }

    @Test
    public void open_ResealedAmount_ReportsInvalidSignature() throws Exception {
        StoredOrder stored = fixed.withAmount(sealed(OTHER_AMOUNT, OrderFieldLocations.amount(FOLIO))).build();

        assertEquals(Optional.of(OrderTampering.INVALID_SIGNATURE), tamperingOf(stored));
    }

    @Test
    public void open_CreatedAtMoved_OpensWithStoredDate() throws Exception {
        StoredOrder stored = fixed.withCreatedAt(OrderTimestamp.of(MOVED_CREATED_AT).getInstant()).build();

        assertEquals(MOVED_CREATED_AT, opener.open(stored).getOrder().getCreatedAt().getValue());
    }

    @Test
    public void open_ShortSignature_ReportsInvalidValue() throws Exception {
        StoredOrder stored = fixed.withSignature(new byte[OrderSignature.MIN_BYTES - 1]).build();

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), tamperingOf(stored));
    }

    @Test
    public void open_InvalidStoredAmount_ReportsInvalidValue() throws Exception {
        StoredOrder stored = fixed.withAmount(sealed(INVALID_AMOUNT, OrderFieldLocations.amount(FOLIO))).build();

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), tamperingOf(stored));
    }

    @Test
    public void open_AmountWithoutDecimals_ReportsInvalidValue() throws Exception {
        StoredOrder stored = fixed.withAmount(sealed(TestOrders.AMOUNT, OrderFieldLocations.amount(FOLIO))).build();

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), tamperingOf(stored));
    }

    @Test
    public void open_DecomposedBeneficiary_ReportsInvalidValue() throws Exception {
        byte[] beneficiary = sealed(DECOMPOSED_BENEFICIARY, OrderFieldLocations.beneficiary(FOLIO));

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE),
                tamperingOf(fixed.withBeneficiary(beneficiary).build()));
    }

    @Test
    public void open_WindowsNewlineDescription_ReportsInvalidValue() throws Exception {
        byte[] description = sealed(WINDOWS_DESCRIPTION, OrderFieldLocations.description(FOLIO));

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE),
                tamperingOf(fixed.withDescription(description).build()));
    }

    @Test
    public void open_UnknownStatus_ReportsInvalidValue() throws Exception {
        StoredOrder stored = fixed.withStatusValue(UNKNOWN_STATUS).build();

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), tamperingOf(stored));
    }

    @Test
    public void open_InvalidFolio_ReportsInvalidValue() throws Exception {
        StoredOrder stored = fixed.withFolio(INVALID_FOLIO).build();

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), tamperingOf(stored));
    }

    @Test
    public void open_InvalidRequester_ReportsInvalidValue() throws Exception {
        StoredOrder stored = fixed.withRequester(INVALID_REQUESTER).build();

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE), tamperingOf(stored));
    }

    @Test
    public void open_TamperedOrder_KeepsStoredFolio() throws Exception {
        StoredOrder stored = fixed.withRequesterKey(Optional.empty()).build();

        assertEquals(Optional.of(TestOrders.FOLIO), tamperedFolioOf(stored));
    }

    @Test
    public void openSummary_FixedVector_ReturnsFolio() throws Exception {
        assertEquals(TestOrders.FOLIO, opener.openSummary(fixed.buildSummary()).getFolio().getValue());
    }

    @Test
    public void openSummary_FixedVector_ReturnsAmount() throws Exception {
        assertEquals(Amount.of(TestOrders.AMOUNT).getValue(),
                opener.openSummary(fixed.buildSummary()).getAmount().getValue());
    }

    @Test
    public void openSummary_FixedVector_ReturnsRequester() throws Exception {
        assertEquals(TestOrders.REQUESTER, opener.openSummary(fixed.buildSummary()).getRequester().getValue());
    }

    @Test
    public void openSummary_OtherRequester_ReturnsThatRequester() throws Exception {
        StoredSummary stored = fixed.withRequester(OTHER_REQUESTER).buildSummary();

        assertEquals(OTHER_REQUESTER, opener.openSummary(stored).getRequester().getValue());
    }

    @Test
    public void openSummary_FixedVector_ReturnsCreatedAt() throws Exception {
        assertEquals(TestOrders.CREATED_AT, opener.openSummary(fixed.buildSummary()).getCreatedAt().getValue());
    }

    @Test
    public void openSummary_AmountOfOtherFolio_ReportsUnreadableField() throws Exception {
        byte[] otherAmount = StoredOrderBuilder.of(signedWithFolio(OTHER_FOLIO)).getAmount();

        assertEquals(Optional.of(OrderTampering.UNREADABLE_FIELD),
                summaryTamperingOf(fixed.withAmount(otherAmount).buildSummary()));
    }

    @Test
    public void openSummary_InvalidRequester_ReportsInvalidValue() throws Exception {
        assertEquals(Optional.of(OrderTampering.INVALID_VALUE),
                summaryTamperingOf(fixed.withRequester(INVALID_REQUESTER).buildSummary()));
    }

    @Test
    public void openSummary_AmountWithoutDecimals_ReportsInvalidValue() throws Exception {
        byte[] amount = sealed(TestOrders.AMOUNT, OrderFieldLocations.amount(FOLIO));

        assertEquals(Optional.of(OrderTampering.INVALID_VALUE),
                summaryTamperingOf(fixed.withAmount(amount).buildSummary()));
    }

    @Test
    public void openSummary_InvalidFolio_ReportsEncodedFolio() throws Exception {
        String encoded = OrderOpener.ENCODED_FOLIO_PREFIX
                + Base64.getEncoder().encodeToString(INVALID_FOLIO.getBytes(StandardCharsets.UTF_8));

        assertEquals(Optional.of(encoded), summaryFolioOf(fixed.withFolio(INVALID_FOLIO).buildSummary()));
    }

    @Test
    public void openSummary_InvalidFolio_ReportsInvalidValue() throws Exception {
        assertEquals(Optional.of(OrderTampering.INVALID_VALUE),
                summaryTamperingOf(fixed.withFolio(INVALID_FOLIO).buildSummary()));
    }

    private StoredOrder withOnly(StoredDocument document) {
        return fixed.withDocuments(Collections.singletonList(document)).build();
    }

    private Optional<OrderTampering> tamperingOf(StoredOrder stored) throws GeneralSecurityException {
        Optional<OrderTampering> tampering = Optional.empty();
        try {
            opener.open(stored);
        } catch (OrderTamperedException e) {
            tampering = Optional.of(e.getTampering());
        }

        return tampering;
    }

    private Optional<String> tamperedFolioOf(StoredOrder stored) throws GeneralSecurityException {
        Optional<String> folio = Optional.empty();
        try {
            opener.open(stored);
        } catch (OrderTamperedException e) {
            folio = Optional.of(e.getFolio());
        }

        return folio;
    }

    private Optional<String> summaryFolioOf(StoredSummary stored) throws GeneralSecurityException {
        Optional<String> folio = Optional.empty();
        try {
            opener.openSummary(stored);
        } catch (OrderTamperedException e) {
            folio = Optional.of(e.getFolio());
        }

        return folio;
    }

    private Optional<OrderTampering> summaryTamperingOf(StoredSummary stored) throws GeneralSecurityException {
        Optional<OrderTampering> tampering = Optional.empty();
        try {
            opener.openSummary(stored);
        } catch (OrderTamperedException e) {
            tampering = Optional.of(e.getTampering());
        }

        return tampering;
    }

    private static SignedOrder signedWithFolio(String folio) {
        return new SignedOrder(TestOrders.withFolio(folio, TestDocuments.pdf()), TestOrders.fixedSignature());
    }

    private static SignedOrder signedWithTwoDocuments() {
        return new SignedOrder(TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png()),
                TestOrders.fixedSignature());
    }

    private static byte[] flipped(byte[] value) {
        byte[] copy = value.clone();
        copy[copy.length - 1] ^= LAST_BIT;

        return copy;
    }

    private static StoredOrderBuilder requesterSigned(NewOrder order) throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), SignedOrderContent.of(order));
        SignedOrder signed = new SignedOrder(order, OrderSignature.of(signature));

        return StoredOrderBuilder.of(signed).withRequesterKey(
                Optional.of(TestRsaKeys.requester().getPublic().getEncoded()));
    }

    private static byte[] sealed(String text, FieldLocation location) throws GeneralSecurityException {
        return new FieldCipher(TestSecretKeys.dataKey()).encrypt(text.getBytes(StandardCharsets.UTF_8), location);
    }

    private static byte[] otherKey() throws GeneralSecurityException {
        return TestRsaKeys.other().getPublic().getEncoded();
    }
}
