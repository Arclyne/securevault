package mx.uv.fei.securevault.client.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

import mx.uv.fei.securevault.client.domain.ReceivedDocument;


public final class DocumentExporter {

    private static final String CURRENT_FOLDER = ".";
    private static final String PARENT_FOLDER = "..";
    private static final String INVALID_NAME_MESSAGE = "El nombre del documento no es válido: ";

    private DocumentExporter() {
    }

    public static Path export(ReceivedDocument document, Path folder) throws IOException {
        Path target = folder.resolve(safeNameOf(document.getName()));
        Files.write(target, document.getContent(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);

        return target;
    }

    private static Path safeNameOf(String name) {
        Path fileName;
        try {
            fileName = Paths.get(name).getFileName();
        } catch (InvalidPathException e) {
            throw new IllegalArgumentException(INVALID_NAME_MESSAGE + name, e);
        }
        if (fileName == null || CURRENT_FOLDER.equals(fileName.toString())
                || PARENT_FOLDER.equals(fileName.toString())) {
            throw new IllegalArgumentException(INVALID_NAME_MESSAGE + name);
        }

        return fileName;
    }
}
