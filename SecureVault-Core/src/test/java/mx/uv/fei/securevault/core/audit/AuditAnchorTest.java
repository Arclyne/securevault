package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


public class AuditAnchorTest {

    private static final String ANCHOR_FILE = "security-log.anchor";
    private static final String FIRST_HASH = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String SECOND_HASH = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    @TempDir
    Path folder;

    @Test
    public void readLatestHash_MissingFile_ReturnsEmpty() throws Exception {
        AuditAnchor anchor = new AuditAnchor(folder.resolve(ANCHOR_FILE));

        assertEquals(Optional.empty(), anchor.readLatestHash());
    }

    @Test
    public void saveLatestHash_TwoSaves_KeepsLastHash() throws Exception {
        AuditAnchor anchor = new AuditAnchor(folder.resolve(ANCHOR_FILE));
        anchor.saveLatestHash(FIRST_HASH);
        anchor.saveLatestHash(SECOND_HASH);

        Optional<String> latestHash = anchor.readLatestHash();

        assertEquals(Optional.of(SECOND_HASH), latestHash);
    }
}
