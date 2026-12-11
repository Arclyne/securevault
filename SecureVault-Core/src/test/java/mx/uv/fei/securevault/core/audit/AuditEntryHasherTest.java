package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;

import javax.crypto.spec.SecretKeySpec;

import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import org.junit.jupiter.api.Test;


public class AuditEntryHasherTest {

    private static final String LOWERCASE_HEX_64 = "^[0-9a-f]{64}$";
    private static final String OTHER_ENCODED_KEY = "b3RoZXItYXVkaXQta2V5LWZvci10ZXN0cy0zMi1ieXRlcw==";
    private static final String OTHER_PREVIOUS_HASH =
            "1111111111111111111111111111111111111111111111111111111111111111";

    private final AuditEntryHasher hasher = new AuditEntryHasher(TestAuditEntries.key());
    private final AuditLogEntry entry = TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);

    @Test
    public void hash_AnyEntry_ReturnsLowercaseHex() throws Exception {
        String hash = hasher.hash(entry, AuditEntryHasher.GENESIS_HASH);

        assertTrue(hash.matches(LOWERCASE_HEX_64));
    }

    @Test
    public void hash_SameInput_ReturnsSameHash() throws Exception {
        String first = hasher.hash(entry, AuditEntryHasher.GENESIS_HASH);

        String second = hasher.hash(entry, AuditEntryHasher.GENESIS_HASH);

        assertEquals(first, second);
    }

    @Test
    public void hash_DifferentKey_ReturnsDifferentHash() throws Exception {
        AuditEntryHasher otherHasher = new AuditEntryHasher(new SecretKeySpec(
                Base64.getDecoder().decode(OTHER_ENCODED_KEY), MessageAuthenticator.ALGORITHM));

        String otherHash = otherHasher.hash(entry, AuditEntryHasher.GENESIS_HASH);

        assertNotEquals(hasher.hash(entry, AuditEntryHasher.GENESIS_HASH), otherHash);
    }

    @Test
    public void hash_DifferentPreviousHash_ReturnsDifferentHash() throws Exception {
        String otherHash = hasher.hash(entry, OTHER_PREVIOUS_HASH);

        assertNotEquals(hasher.hash(entry, AuditEntryHasher.GENESIS_HASH), otherHash);
    }
}
