package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


public class SupportingDocumentTest {

    private static final DocumentName NAME = DocumentName.of(TestDocuments.PDF_NAME);
    private static final byte[] JPEG_CONTENT = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0, 0x00};
    private static final byte[] GIF_CONTENT = "GIF89a test".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHORTER_THAN_MAGIC = {0x25, 0x50};
    private static final byte CHANGED_BYTE = 0x00;
    private static final byte[] ENCRYPTED_MARKER = {0x07};
    private static final int FIRST_BYTE = 0;

    @Test
    public void of_Pdf_KeepsContent() {
        assertArrayEquals(TestDocuments.pdfContent(), SupportingDocument.of(NAME, TestDocuments.pdfContent())
                .getContent());
    }

    @Test
    public void of_Png_KeepsContent() {
        assertArrayEquals(TestDocuments.pngContent(), SupportingDocument.of(NAME, TestDocuments.pngContent())
                .getContent());
    }

    @Test
    public void of_Jpeg_KeepsContent() {
        assertArrayEquals(JPEG_CONTENT, SupportingDocument.of(NAME, JPEG_CONTENT).getContent());
    }

    @Test
    public void of_Gif_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocument.of(NAME, GIF_CONTENT));
    }

    @Test
    public void of_ShorterThanMagic_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocument.of(NAME, SHORTER_THAN_MAGIC));
    }

    @Test
    public void of_EmptyContent_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocument.of(NAME, new byte[0]));
    }

    @Test
    public void of_NullContent_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocument.of(NAME, null));
    }

    @Test
    public void of_NullName_ThrowsIllegalArgument() {
        assertThrows(IllegalArgumentException.class, () -> SupportingDocument.of(null, TestDocuments.pdfContent()));
    }

    @Test
    public void of_LargestContent_KeepsSize() {
        byte[] content = TestDocuments.pdfOfSize(SupportingDocument.MAX_CONTENT_BYTES);

        assertEquals(SupportingDocument.MAX_CONTENT_BYTES, SupportingDocument.of(NAME, content).getSize());
    }

    @Test
    public void of_OverLargestContent_ThrowsIllegalArgument() {
        byte[] content = TestDocuments.pdfOfSize(SupportingDocument.MAX_CONTENT_BYTES + 1);

        assertThrows(IllegalArgumentException.class, () -> SupportingDocument.of(NAME, content));
    }

    @Test
    public void of_InputChangedAfterwards_KeepsOriginal() {
        byte[] content = TestDocuments.pdfContent();
        SupportingDocument document = SupportingDocument.of(NAME, content);
        content[FIRST_BYTE] = CHANGED_BYTE;

        assertArrayEquals(TestDocuments.pdfContent(), document.getContent());
    }

    @Test
    public void getContent_CopyChanged_KeepsOriginal() {
        SupportingDocument document = SupportingDocument.of(NAME, TestDocuments.pdfContent());
        document.getContent()[FIRST_BYTE] = CHANGED_BYTE;

        assertArrayEquals(TestDocuments.pdfContent(), document.getContent());
    }

    @Test
    public void encryptWith_AnyEncryptor_ReturnsItsResult() throws Exception {
        byte[] encrypted = TestDocuments.pdf().encryptWith(content -> ENCRYPTED_MARKER);

        assertSame(ENCRYPTED_MARKER, encrypted);
    }

    @Test
    public void encryptWith_AnyEncryptor_ReceivesContent() throws Exception {
        byte[] received = TestDocuments.pdf().encryptWith(content -> content.clone());

        assertArrayEquals(TestDocuments.pdfContent(), received);
    }

    @Test
    public void getHash_Pdf_IsDigestOfContent() {
        assertEquals(DocumentHash.digestOf(TestDocuments.pdfContent()), TestDocuments.pdf().getHash());
    }

    @Test
    public void getName_Pdf_ReturnsName() {
        assertEquals(TestDocuments.PDF_NAME, TestDocuments.pdf().getName().getValue());
    }
}
