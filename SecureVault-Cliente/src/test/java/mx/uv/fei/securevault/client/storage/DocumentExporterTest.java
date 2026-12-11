package mx.uv.fei.securevault.client.storage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class DocumentExporterTest {

    private static final byte[] CONTENT = "contenido".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path folder;

    @Test
    void exportAll_PlainName_WritesContent() throws IOException {
        Path written = DocumentExporter.exportAll(listOf("factura.pdf"), folder).get(0);

        assertArrayEquals(CONTENT, Files.readAllBytes(written));
    }

    @Test
    void exportAll_NameWithFolders_StaysInChosenFolder() throws IOException {
        Path written = DocumentExporter.exportAll(listOf("../../factura.pdf"), folder).get(0);

        assertEquals(folder, written.getParent());
    }

    @Test
    void exportAll_ExistingFile_DoesNotOverwrite() throws IOException {
        Files.write(folder.resolve("factura.pdf"), new byte[]{1});
        List<ReceivedDocument> documents = listOf("factura.pdf");

        assertThrows(FileAlreadyExistsException.class, () -> DocumentExporter.exportAll(documents, folder));
    }

    @Test
    void exportAll_ParentFolderName_IsRejected() {
        List<ReceivedDocument> documents = listOf("..");

        assertThrows(IllegalArgumentException.class, () -> DocumentExporter.exportAll(documents, folder));
    }

    @Test
    void exportAll_RepeatedNames_IsRejected() {
        List<ReceivedDocument> documents = listOf("factura.pdf", "factura.pdf");

        assertThrows(IllegalArgumentException.class, () -> DocumentExporter.exportAll(documents, folder));
    }

    @Test
    void exportAll_SecondTargetExists_WritesNothing() throws IOException {
        Files.write(folder.resolve("b.pdf"), new byte[]{1});

        assertFalse(firstFileExistsAfterExport());
    }

    private boolean firstFileExistsAfterExport() throws IOException {
        try {
            DocumentExporter.exportAll(listOf("a.pdf", "b.pdf"), folder);
        } catch (FileAlreadyExistsException e) {
            return Files.exists(folder.resolve("a.pdf"));
        }

        return true;
    }

    private static List<ReceivedDocument> listOf(String... names) {
        List<ReceivedDocument> documents = new ArrayList<>();
        for (String name : names) {
            documents.add(documentNamed(name));
        }

        return documents;
    }

    private static ReceivedDocument documentNamed(String name) {
        return new ReceivedDocument(name, "hash", CONTENT);
    }
}
