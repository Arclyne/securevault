package mx.uv.fei.securevault.client.domain;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;


public final class SupportingDocument {

    private static final long MAX_SIZE_BYTES = 2L * 1024 * 1024;
    private static final int MAX_NAME_LENGTH = 100;
    private static final byte[] PDF_SIGNATURE = {0x25, 0x50, 0x44, 0x46};
    private static final byte[] PNG_SIGNATURE = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    private static final byte[] JPG_SIGNATURE = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF};

    private final String fileName;
    private final byte[] content;

    private SupportingDocument(String fileName, byte[] content) {
        if (content.length == 0 || content.length > MAX_SIZE_BYTES) {
            throw new IllegalArgumentException("El documento debe pesar máximo 2 MB");
        }
        if (!hasAllowedFormat(content)) {
            throw new IllegalArgumentException("El documento debe ser PDF, JPG o PNG");
        }
        this.fileName = fileName;
        this.content = content;
    }

    public static SupportingDocument fromFile(File file) throws IOException {
        if (file == null) {
            throw new IllegalArgumentException("No se eligió ningún archivo");
        }
        if (file.length() > MAX_SIZE_BYTES) {
            throw new IllegalArgumentException("El documento debe pesar máximo 2 MB");
        }
        if (file.getName().length() > MAX_NAME_LENGTH) {
            throw new IllegalArgumentException("El nombre del archivo debe tener máximo 100 caracteres");
        }
        byte[] fileContent = Files.readAllBytes(file.toPath());
        return new SupportingDocument(file.getName(), fileContent);
    }

    private static boolean hasAllowedFormat(byte[] content) {
        return startsWith(content, PDF_SIGNATURE)
                || startsWith(content, PNG_SIGNATURE)
                || startsWith(content, JPG_SIGNATURE);
    }

    private static boolean startsWith(byte[] content, byte[] signature) {
        boolean matches = content.length >= signature.length;
        for (int i = 0; matches && i < signature.length; i++) {
            matches = content[i] == signature[i];
        }
        return matches;
    }

    public String getFileName() {
        return fileName;
    }

    public byte[] getContent() {
        return content.clone();
    }
}