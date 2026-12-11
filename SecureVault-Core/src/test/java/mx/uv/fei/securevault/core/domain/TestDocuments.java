package mx.uv.fei.securevault.core.domain;


import java.nio.charset.StandardCharsets;
import java.util.Arrays;


public final class TestDocuments {

    public static final String PDF_NAME = "factura.pdf";
    public static final String PNG_NAME = "recibo.png";
    public static final String PDF_TEXT = "%PDF-1.7 SecureVault test document";
    public static final byte[] PNG_SIGNATURE = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    public static final String PNG_TRAILER = " test image";
    private static final byte[] PDF_MAGIC = {0x25, 0x50, 0x44, 0x46};
    private static final int START = 0;

    private TestDocuments() {
    }

    public static byte[] pdfContent() {
        return PDF_TEXT.getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] pngContent() {
        byte[] trailer = PNG_TRAILER.getBytes(StandardCharsets.US_ASCII);
        byte[] content = Arrays.copyOf(PNG_SIGNATURE, PNG_SIGNATURE.length + trailer.length);
        System.arraycopy(trailer, START, content, PNG_SIGNATURE.length, trailer.length);

        return content;
    }

    public static byte[] pdfOfSize(int size) {
        byte[] content = new byte[size];
        System.arraycopy(PDF_MAGIC, START, content, START, PDF_MAGIC.length);

        return content;
    }

    public static SupportingDocument pdf() {
        return SupportingDocument.of(DocumentName.of(PDF_NAME), pdfContent());
    }

    public static SupportingDocument pdfNamed(String name) {
        return SupportingDocument.of(DocumentName.of(name), pdfContent());
    }

    public static SupportingDocument png() {
        return SupportingDocument.of(DocumentName.of(PNG_NAME), pngContent());
    }

    public static SupportingDocument pdfOfSizeNamed(int size, String name) {
        return SupportingDocument.of(DocumentName.of(name), pdfOfSize(size));
    }
}
