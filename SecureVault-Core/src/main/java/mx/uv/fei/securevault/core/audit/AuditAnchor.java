package mx.uv.fei.securevault.core.audit;


import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Optional;


public final class AuditAnchor {

    private static final String TEMPORARY_SUFFIX = ".tmp";

    private final Path anchorFile;

    public AuditAnchor(Path anchorFile) {
        this.anchorFile = anchorFile;
    }

    public Optional<String> readLatestHash() throws IOException {
        Optional<String> latestHash = Optional.empty();
        if (Files.isRegularFile(anchorFile)) {
            latestHash = Optional.of(new String(Files.readAllBytes(anchorFile), StandardCharsets.UTF_8).trim());
        }

        return latestHash;
    }

    public void saveLatestHash(String hash) throws IOException {
        Path temporaryFile = anchorFile.resolveSibling(anchorFile.getFileName() + TEMPORARY_SUFFIX);
        Files.write(temporaryFile, hash.getBytes(StandardCharsets.UTF_8));
        Files.move(temporaryFile, anchorFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }
}
