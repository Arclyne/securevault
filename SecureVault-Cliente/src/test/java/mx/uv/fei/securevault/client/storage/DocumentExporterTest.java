package mx.uv.fei.securevault.client.storage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;

import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class DocumentExporterTest {

    private static final byte[] CONTENT = "contenido".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path folder;

    @Test
    void export_PlainName_WritesContent() throws IOException {
        Path written = DocumentExporter.export(documentNamed("factura.pdf"), folder);

        assertArrayEquals(CONTENT, Files.readAllBytes(written));
    }

    @Test
    void export_NameWithFolders_StaysInChosenFolder() throws IOException {
        Path written = DocumentExporter.export(documentNamed("../../factura.pdf"), folder);

        assertEquals(folder, written.getParent());
    }

    @Test
    void export_ExistingFile_DoesNotOverwrite() throws IOException {
        Files.write(folder.resolve("factura.pdf"), new byte[]{1});
        ReceivedDocument document = documentNamed("factura.pdf");

        assertThrows(FileAlreadyExistsException.class, () -> DocumentExporter.export(document, folder));
    }

    @Test
    void export_ParentFolderName_IsRejected() {
        ReceivedDocument document = documentNamed("..");

        assertThrows(IllegalArgumentException.class, () -> DocumentExporter.export(document, folder));
    }

    private static ReceivedDocument documentNamed(String name) {
        return new ReceivedDocument(name, "hash", CONTENT);
    }
}
