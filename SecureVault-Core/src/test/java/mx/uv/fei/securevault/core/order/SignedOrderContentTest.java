package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Collections;

import mx.uv.fei.securevault.core.domain.Amount;
import mx.uv.fei.securevault.core.domain.Beneficiary;
import mx.uv.fei.securevault.core.domain.Description;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderSignature;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.SupportingDocuments;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import org.junit.jupiter.api.Test;


public class SignedOrderContentTest {

    private static final String ORDER_TEXT =
            "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|Jos\u00e9 P\u00e9rez|Pago de factura 12\nmarzo";
    private static final String PDF_HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final String PNG_HASH = "65a7fff4b8a29049ce83214f49bbe322c28957206bfd5adc139b0a46c59d5668";
    private static final String AGREED_SEPARATOR = "|";
    private static final String ANNEX_HASH = "082a1c1ae319249428060c287cafdcd3fdcfa53cc713abe25ce01819ad1dbfbf";
    private static final String ANNEX_NAME = "anexo.pdf";
    private static final int ANNEX_BYTES = 64;
    private static final String FOLIO_WITHOUT_LAST_DIGIT = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c7";
    private static final String RENAMED_DOCUMENT = "Recibo P\u00e9rez.pdf";
    private static final String OTHER_CREATED_AT = "2026-12-11T17:04:59.999Z";
    private static final String CHANGED_DESCRIPTION = "Pago de factura 13\nmarzo";
    private static final String DECOMPOSED_BENEFICIARY = "Jose\u0301 Pe\u0301rez";
    private static final String WINDOWS_DESCRIPTION = "Pago de factura 12\r\nmarzo";

    @Test
    public void of_OneDocument_MatchesAgreedFormat() {
        byte[] expected = (ORDER_TEXT + AGREED_SEPARATOR + PDF_HASH).getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(expected, SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf())));
    }

    @Test
    public void of_TwoDocuments_AppendsHashesInOrder() {
        String text = ORDER_TEXT + AGREED_SEPARATOR + PDF_HASH + AGREED_SEPARATOR + PNG_HASH;

        assertArrayEquals(text.getBytes(StandardCharsets.UTF_8),
                SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png())));
    }

    @Test
    public void of_ThreeDocuments_AppendsHashesInOrder() {
        String text = ORDER_TEXT + AGREED_SEPARATOR + PDF_HASH + AGREED_SEPARATOR + PNG_HASH + AGREED_SEPARATOR
                + ANNEX_HASH;

        assertArrayEquals(text.getBytes(StandardCharsets.UTF_8), SignedOrderContent.of(TestOrders.withDocuments(
                TestDocuments.pdf(), TestDocuments.png(), TestDocuments.pdfOfSizeNamed(ANNEX_BYTES, ANNEX_NAME))));
    }

    @Test
    public void of_RenamedDocument_KeepsContent() {
        byte[] original = SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf()));

        assertArrayEquals(original,
                SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdfNamed(RENAMED_DOCUMENT))));
    }

    @Test
    public void of_OtherCreatedAt_KeepsContent() {
        byte[] original = SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf()));

        assertArrayEquals(original, SignedOrderContent.of(
                orderWith(TestOrders.BENEFICIARY, TestOrders.DESCRIPTION, OTHER_CREATED_AT)));
    }

    @Test
    public void of_SignedByRequester_Verifies() throws Exception {
        byte[] content = SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf()));
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), content);

        assertTrue(new SignatureVerifier().verify(TestRsaKeys.requester().getPublic(), content,
                OrderSignature.of(signature)));
    }

    @Test
    public void of_DescriptionChangedAfterSigning_FailsVerification() throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(),
                SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf())));
        byte[] changed = SignedOrderContent.of(
                orderWith(TestOrders.BENEFICIARY, CHANGED_DESCRIPTION, TestOrders.CREATED_AT));

        assertFalse(new SignatureVerifier().verify(TestRsaKeys.requester().getPublic(), changed,
                OrderSignature.of(signature)));
    }

    @Test
    public void of_FixedVector_VerifiesWithCertificateKey() throws Exception {
        byte[] content = SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf()));
        OrderSignature signature = TestOrders.fixedSignature();

        assertTrue(new SignatureVerifier().verify(TestOrders.certificateKey(), content, signature));
    }

    @Test
    public void of_DecomposedBeneficiary_VerifiesFixedSignature() throws Exception {
        byte[] content = SignedOrderContent.of(
                orderWith(DECOMPOSED_BENEFICIARY, TestOrders.DESCRIPTION, TestOrders.CREATED_AT));
        OrderSignature signature = TestOrders.fixedSignature();

        assertTrue(new SignatureVerifier().verify(TestOrders.certificateKey(), content, signature));
    }

    @Test
    public void of_WindowsNewlineDescription_VerifiesFixedSignature() throws Exception {
        byte[] content = SignedOrderContent.of(
                orderWith(TestOrders.BENEFICIARY, WINDOWS_DESCRIPTION, TestOrders.CREATED_AT));
        OrderSignature signature = TestOrders.fixedSignature();

        assertTrue(new SignatureVerifier().verify(TestOrders.certificateKey(), content, signature));
    }

    @Test
    public void folioOf_ContainsSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> Folio.of(FOLIO_WITHOUT_LAST_DIGIT + SignedOrderContent.SEPARATOR));
    }

    @Test
    public void amountOf_ContainsSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> Amount.of("1500" + SignedOrderContent.SEPARATOR + "00"));
    }

    @Test
    public void beneficiaryOf_ContainsSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> Beneficiary.of("Jos\u00e9" + SignedOrderContent.SEPARATOR + "P\u00e9rez"));
    }

    @Test
    public void descriptionOf_ContainsSeparator_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class,
                () -> Description.of("Pago de factura" + SignedOrderContent.SEPARATOR + "marzo"));
    }

    private static NewOrder orderWith(String beneficiary, String description, String createdAt) {
        return new NewOrder(Folio.of(TestOrders.FOLIO), Amount.of(TestOrders.AMOUNT), Beneficiary.of(beneficiary),
                Description.of(description), OrderTimestamp.of(createdAt),
                SupportingDocuments.of(Collections.singletonList(TestDocuments.pdf())));
    }
}
