package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class OrderContentTest {

    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String CORE_SIGNED_TEXT = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|Jos\u00e9 P\u00e9rez"
            + "|Pago de factura 12\nmarzo|479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final byte[] DOCUMENT_BYTES =
            "%PDF-1.7 SecureVault test document".getBytes(StandardCharsets.US_ASCII);
    private static final String COMPOSED_BENEFICIARY = "Jos\u00e9 P\u00e9rez";
    private static final String DECOMPOSED_BENEFICIARY = "Jose\u0301 Pe\u0301rez";

    @TempDir
    Path folder;

    @Test
    void toSignedText_CoreExample_MatchesCoreText() throws IOException {
        OrderContent content = contentWith(COMPOSED_BENEFICIARY, "Pago de factura 12\nmarzo");

        assertEquals(CORE_SIGNED_TEXT, content.toSignedText());
    }

    @Test
    void toSignedText_DecomposedAccentsAndWindowsLineBreak_MatchesCoreText() throws IOException {
        OrderContent content = contentWith(DECOMPOSED_BENEFICIARY, "Pago de factura 12\r\nmarzo");

        assertEquals(CORE_SIGNED_TEXT, content.toSignedText());
    }

    private OrderContent contentWith(String beneficiary, String description) throws IOException {
        File document = folder.resolve("factura.pdf").toFile();
        Files.write(document.toPath(), DOCUMENT_BYTES);

        return new OrderContent(FOLIO, new Amount("1500"), new Beneficiary(beneficiary),
                new Description(description), SupportingDocument.fromFile(document));
    }
}
