package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.AEADBadTagException;

import mx.uv.fei.securevault.core.domain.DocumentIndex;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.FieldLocation;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class OrderSealerTest {

    private static final String NORMALIZED_AMOUNT = "1500.00";
    private static final int FIRST = 0;
    private static final int SECOND = 1;
    private static final Folio FOLIO = Folio.of(TestOrders.FOLIO);

    private final FieldCipher cipher = new FieldCipher(TestSecretKeys.dataKey());
    private SignedOrder signed;
    private SealedOrder sealed;

    @BeforeEach
    public void seal() throws Exception {
        signed = new SignedOrder(TestOrders.withDocuments(TestDocuments.pdf(), TestDocuments.png()),
                TestOrders.fixedSignature());
        sealed = new OrderSealer(cipher).seal(signed);
    }

    @Test
    public void seal_Amount_DecryptsToTwoDecimals() throws Exception {
        assertEquals(NORMALIZED_AMOUNT, textOf(sealed.getAmount(), OrderFieldLocations.amount(FOLIO)));
    }

    @Test
    public void seal_Beneficiary_DecryptsToBeneficiary() throws Exception {
        assertEquals(TestOrders.BENEFICIARY, textOf(sealed.getBeneficiary(), OrderFieldLocations.beneficiary(FOLIO)));
    }

    @Test
    public void seal_Description_DecryptsToDescription() throws Exception {
        assertEquals(TestOrders.DESCRIPTION, textOf(sealed.getDescription(), OrderFieldLocations.description(FOLIO)));
    }

    @Test
    public void seal_FirstDocument_IsNumberedOne() {
        assertEquals(DocumentIndex.of(DocumentIndex.FIRST), sealed.getDocuments().get(FIRST).getIndex());
    }

    @Test
    public void seal_SecondDocument_IsNumberedTwo() {
        assertEquals(DocumentIndex.of(DocumentIndex.FIRST + 1), sealed.getDocuments().get(SECOND).getIndex());
    }

    @Test
    public void seal_SecondDocumentName_DecryptsToName() throws Exception {
        DocumentIndex index = DocumentIndex.of(DocumentIndex.FIRST + 1);

        assertEquals(TestDocuments.PNG_NAME, textOf(sealed.getDocuments().get(SECOND).getName(),
                OrderFieldLocations.documentName(FOLIO, index)));
    }

    @Test
    public void seal_SecondDocumentContent_DecryptsToContent() throws Exception {
        DocumentIndex index = DocumentIndex.of(DocumentIndex.FIRST + 1);

        assertArrayEquals(TestDocuments.pngContent(), cipher.decrypt(sealed.getDocuments().get(SECOND).getContent(),
                OrderFieldLocations.documentContent(FOLIO, index)));
    }

    @Test
    public void seal_SecondDocumentContent_IsBoundToItsIndex() {
        byte[] content = sealed.getDocuments().get(SECOND).getContent();
        FieldLocation firstPosition = OrderFieldLocations.documentContent(FOLIO, DocumentIndex.of(DocumentIndex.FIRST));

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(content, firstPosition));
    }

    @Test
    public void seal_FirstDocument_KeepsHash() {
        assertEquals(TestDocuments.pdf().getHash(), sealed.getDocuments().get(FIRST).getHash());
    }

    @Test
    public void seal_AnyOrder_KeepsSignedOrder() {
        assertSame(signed, sealed.getSigned());
    }

    private String textOf(byte[] encrypted, FieldLocation location) throws GeneralSecurityException {
        return new String(cipher.decrypt(encrypted, location), StandardCharsets.UTF_8);
    }
}
