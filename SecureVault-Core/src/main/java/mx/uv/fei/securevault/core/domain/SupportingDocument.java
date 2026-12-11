package mx.uv.fei.securevault.core.domain;


import java.security.GeneralSecurityException;


public final class SupportingDocument {

    public static final int BYTES_PER_MEBIBYTE = 1024 * 1024;
    public static final int MAX_CONTENT_MEBIBYTES = 2;
    public static final int MAX_CONTENT_BYTES = MAX_CONTENT_MEBIBYTES * BYTES_PER_MEBIBYTE;
    private static final byte[] PDF_MAGIC = {0x25, 0x50, 0x44, 0x46};
    private static final byte[] PNG_MAGIC = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    private static final byte[] JPEG_MAGIC = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF};
    private static final String MISSING_NAME_MESSAGE = "Supporting document needs a name";
    private static final String INVALID_SIZE_MESSAGE = "Supporting document is empty or too large";
    private static final String UNSUPPORTED_FORMAT_MESSAGE = "Supporting document must be a PDF, PNG or JPEG file";

    private final DocumentName name;
    private final byte[] content;
    private final DocumentHash hash;

    private SupportingDocument(DocumentName name, byte[] content) {
        this.name = name;
        this.content = content;
        this.hash = DocumentHash.digestOf(content);
    }

    public static SupportingDocument of(DocumentName name, byte[] content) {
        if (name == null) {
            throw new IllegalArgumentException(MISSING_NAME_MESSAGE);
        }
        if (content == null || content.length == 0 || content.length > MAX_CONTENT_BYTES) {
            throw new IllegalArgumentException(INVALID_SIZE_MESSAGE);
        }
        if (!hasSupportedFormat(content)) {
            throw new IllegalArgumentException(UNSUPPORTED_FORMAT_MESSAGE);
        }

        return new SupportingDocument(name, content.clone());
    }

    private static boolean hasSupportedFormat(byte[] content) {
        return startsWith(content, PDF_MAGIC) || startsWith(content, PNG_MAGIC) || startsWith(content, JPEG_MAGIC);
    }

    private static boolean startsWith(byte[] content, byte[] magic) {
        boolean matches = content.length >= magic.length;
        for (int index = 0; matches && index < magic.length; index++) {
            matches = content[index] == magic[index];
        }

        return matches;
    }

    public DocumentName getName() {
        return name;
    }

    public byte[] getContent() {
        return content.clone();
    }

    public byte[] encryptWith(ContentEncryptor encryptor) throws GeneralSecurityException {
        return encryptor.encrypt(content);
    }

    public int getSize() {
        return content.length;
    }

    public DocumentHash getHash() {
        return hash;
    }
}
