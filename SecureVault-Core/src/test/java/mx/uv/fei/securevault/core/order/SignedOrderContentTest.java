package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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

    private static final String CONTEXT_LINE = "c2VjdXJldmF1bHQtb3JkZXItdjE=";
    private static final String FOLIO_LINE = "M2YyYjhjMWUtNWE3ZC00ZTJmLTliMWMtMGQ2ZThmNGEyYzcx";
    private static final String AMOUNT_LINE = "MTUwMC4wMA==";
    private static final String BENEFICIARY_LINE = "Sm9zw6kgUMOpcmV6";
    private static final String DESCRIPTION_LINE = "UGFnbyBkZSBmYWN0dXJhIDEyCm1hcnpv";
    private static final String CREATED_AT_LINE = "MjAyNi0xMi0xMVQxNzowMDowMC4wMDBa";
    private static final String PDF_NAME_LINE = "ZmFjdHVyYS5wZGY=";
    private static final String PDF_HASH_LINE =
            "NDc5Y2U1MmFmOGJmNTQxM2ViMWI5ZjhlNmRkYTM0MjAxMDNjY2NkNjBhZWUxZDc4MjJkY2IyZThlNjNjMTdmYQ==";
    private static final String PNG_NAME_LINE = "cmVjaWJvLnBuZw==";
    private static final String PNG_HASH_LINE =
            "NjVhN2ZmZjRiOGEyOTA0OWNlODMyMTRmNDliYmUzMjJjMjg5NTcyMDZiZmQ1YWRjMTM5YjBhNDZjNTlkNTY2OA==";
    private static final String ACCENTED_NAME = "Recibo P\u00e9rez.pdf";
    private static final String ACCENTED_NAME_LINE = "UmVjaWJvIFDDqXJlei5wZGY=";
    private static final String CHANGED_DESCRIPTION = "Pago de factura 13\nmarzo";
    private static final String NEWLINE = "\n";
    private static final String ORDER_LINES = CONTEXT_LINE + NEWLINE + FOLIO_LINE + NEWLINE + AMOUNT_LINE + NEWLINE
            + BENEFICIARY_LINE + NEWLINE + DESCRIPTION_LINE + NEWLINE + CREATED_AT_LINE;

    @Test
    public void of_OneDocument_MatchesSpecification() {
        String expected = ORDER_LINES + NEWLINE + PDF_NAME_LINE + NEWLINE + PDF_HASH_LINE;

        assertEquals(expected, textOf(SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf()))));
    }

    @Test
    public void of_TwoDocuments_ListsThemInOrder() {
        String expected = ORDER_LINES + NEWLINE + PDF_NAME_LINE + NEWLINE + PDF_HASH_LINE + NEWLINE + PNG_NAME_LINE
                + NEWLINE + PNG_HASH_LINE;

        assertEquals(expected, textOf(SignedOrderContent.of(
                TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png()))));
    }

    @Test
    public void of_AccentedDocumentName_EncodesUtf8Name() {
        String expected = ORDER_LINES + NEWLINE + ACCENTED_NAME_LINE + NEWLINE + PDF_HASH_LINE;

        assertEquals(expected, textOf(SignedOrderContent.of(
                TestOrders.withDocuments(TestDocuments.pdfNamed(ACCENTED_NAME)))));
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
        byte[] changed = SignedOrderContent.of(orderWithDescription(CHANGED_DESCRIPTION));

        assertFalse(new SignatureVerifier().verify(TestRsaKeys.requester().getPublic(), changed,
                OrderSignature.of(signature)));
    }

    @Test
    public void of_FixedVector_VerifiesWithCertificateKey() throws Exception {
        byte[] content = SignedOrderContent.of(TestOrders.withDocuments(TestDocuments.pdf()));
        OrderSignature signature = TestOrders.fixedSignature();

        assertTrue(new SignatureVerifier().verify(TestOrders.certificateKey(), content, signature));
    }

    private static NewOrder orderWithDescription(String description) {
        return new NewOrder(Folio.of(TestOrders.FOLIO), Amount.of(TestOrders.AMOUNT),
                Beneficiary.of(TestOrders.BENEFICIARY), Description.of(description),
                OrderTimestamp.of(TestOrders.CREATED_AT),
                SupportingDocuments.of(Collections.singletonList(TestDocuments.pdf())));
    }

    private static String textOf(byte[] content) {
        return new String(content, StandardCharsets.US_ASCII);
    }
}
