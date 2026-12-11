package mx.uv.fei.securevault.client.storage;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import mx.uv.fei.securevault.client.domain.ReceivedDocument;


public final class DocumentExporter {

    private static final String CURRENT_FOLDER = ".";
    private static final String PARENT_FOLDER = "..";
    private static final String INVALID_NAME_MESSAGE = "El nombre del documento no es válido: ";
    private static final String REPEATED_NAME_MESSAGE = "La orden trae dos documentos con el mismo nombre: ";

    private DocumentExporter() {
    }

    public static List<Path> exportAll(List<ReceivedDocument> documents, Path folder) throws IOException {
        List<Path> targets = targetsOf(documents, folder);
        for (Path target : targets) {
            if (Files.exists(target)) {
                throw new FileAlreadyExistsException(target.toString());
            }
        }
        for (int index = 0; index < documents.size(); index++) {
            Files.write(targets.get(index), documents.get(index).getContent(), StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
        }

        return targets;
    }

    private static List<Path> targetsOf(List<ReceivedDocument> documents, Path folder) {
        List<Path> targets = new ArrayList<>();
        Set<Path> seen = new HashSet<>();
        for (ReceivedDocument document : documents) {
            Path fileName = safeNameOf(document.getName());
            if (!seen.add(fileName)) {
                throw new IllegalArgumentException(REPEATED_NAME_MESSAGE + fileName);
            }
            targets.add(folder.resolve(fileName));
        }

        return targets;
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
