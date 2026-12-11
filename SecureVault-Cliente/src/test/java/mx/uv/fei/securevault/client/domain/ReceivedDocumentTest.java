package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;


class ReceivedDocumentTest {

    private static final byte[] CONTENT =
            "%PDF-1.7 SecureVault test document".getBytes(StandardCharsets.US_ASCII);
    private static final String CONTENT_HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";

    @Test
    void matchesHash_SameContent_ReturnsTrue() {
        assertTrue(new ReceivedDocument("factura.pdf", CONTENT_HASH, CONTENT).matchesHash());
    }

    @Test
    void matchesHash_ChangedContent_ReturnsFalse() {
        byte[] changed = CONTENT.clone();
        changed[0] = 'X';

        assertFalse(new ReceivedDocument("factura.pdf", CONTENT_HASH, changed).matchesHash());
    }
}
