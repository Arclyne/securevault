package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import javax.crypto.AEADBadTagException;

import mx.uv.fei.securevault.core.domain.DocumentIndex;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import org.junit.jupiter.api.Test;


public class OrderFieldLocationsTest {

    private static final Folio FOLIO = Folio.of("3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71");
    private static final Folio OTHER_FOLIO = Folio.of("7c9e6679-7425-40de-944b-e07fc1f90ae7");
    private static final DocumentIndex FIRST = DocumentIndex.of(1);
    private static final DocumentIndex SECOND = DocumentIndex.of(2);
    private static final String AMOUNT_DATA = "ordenes\nmonto_cifrado\n3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String BENEFICIARY_DATA =
            "ordenes\nbeneficiario_cifrado\n3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String DESCRIPTION_DATA =
            "ordenes\ndescripcion_cifrada\n3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String DOCUMENT_NAME_DATA =
            "orden_documentos\nnombre_cifrado\n3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71/2";
    private static final String DOCUMENT_CONTENT_DATA =
            "orden_documentos\ncontenido_cifrado\n3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71/2";
    private static final byte[] DOCUMENT = "%PDF-1.7 documento de soporte".getBytes(StandardCharsets.UTF_8);

    private final FieldCipher cipher = new FieldCipher(TestSecretKeys.dataKey());

    @Test
    public void amount_Folio_BindsOrderAmountRow() {
        assertArrayEquals(bytesOf(AMOUNT_DATA), OrderFieldLocations.amount(FOLIO).toAssociatedData());
    }

    @Test
    public void beneficiary_Folio_BindsOrderBeneficiaryRow() {
        assertArrayEquals(bytesOf(BENEFICIARY_DATA), OrderFieldLocations.beneficiary(FOLIO).toAssociatedData());
    }

    @Test
    public void description_Folio_BindsOrderDescriptionRow() {
        assertArrayEquals(bytesOf(DESCRIPTION_DATA), OrderFieldLocations.description(FOLIO).toAssociatedData());
    }

    @Test
    public void documentName_SecondDocument_BindsFolioAndIndex() {
        assertArrayEquals(bytesOf(DOCUMENT_NAME_DATA),
                OrderFieldLocations.documentName(FOLIO, SECOND).toAssociatedData());
    }

    @Test
    public void documentContent_SecondDocument_BindsFolioAndIndex() {
        assertArrayEquals(bytesOf(DOCUMENT_CONTENT_DATA),
                OrderFieldLocations.documentContent(FOLIO, SECOND).toAssociatedData());
    }

    @Test
    public void documentContent_SwappedWithinOrder_FailsToDecrypt() throws Exception {
        byte[] sealed = cipher.encrypt(DOCUMENT, OrderFieldLocations.documentContent(FOLIO, FIRST));

        assertThrows(AEADBadTagException.class,
                () -> cipher.decrypt(sealed, OrderFieldLocations.documentContent(FOLIO, SECOND)));
    }

    @Test
    public void documentContent_MovedToOtherOrder_FailsToDecrypt() throws Exception {
        byte[] sealed = cipher.encrypt(DOCUMENT, OrderFieldLocations.documentContent(FOLIO, FIRST));

        assertThrows(AEADBadTagException.class,
                () -> cipher.decrypt(sealed, OrderFieldLocations.documentContent(OTHER_FOLIO, FIRST)));
    }

    @Test
    public void documentName_UsedAsContent_FailsToDecrypt() throws Exception {
        byte[] sealed = cipher.encrypt(DOCUMENT, OrderFieldLocations.documentName(FOLIO, FIRST));

        assertThrows(AEADBadTagException.class,
                () -> cipher.decrypt(sealed, OrderFieldLocations.documentContent(FOLIO, FIRST)));
    }

    @Test
    public void documentContent_SameLocation_Decrypts() throws Exception {
        byte[] sealed = cipher.encrypt(DOCUMENT, OrderFieldLocations.documentContent(FOLIO, SECOND));

        assertArrayEquals(DOCUMENT, cipher.decrypt(sealed, OrderFieldLocations.documentContent(FOLIO, SECOND)));
    }

    private static byte[] bytesOf(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
