package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;


public class AuditVerificationTest {

    private static final long ALTERED_ENTRY_ID = 7L;

    @Test
    public void isConsistent_Intact_ReturnsTrue() {
        assertTrue(AuditVerification.of(AuditChainStatus.INTACT).isConsistent());
    }

    @Test
    public void isConsistent_AnchorBehind_ReturnsTrue() {
        assertTrue(AuditVerification.of(AuditChainStatus.ANCHOR_BEHIND).isConsistent());
    }

    @Test
    public void isConsistent_EntryAltered_ReturnsFalse() {
        assertFalse(AuditVerification.alteredAt(ALTERED_ENTRY_ID).isConsistent());
    }

    @Test
    public void isConsistent_EntriesMissingAtEnd_ReturnsFalse() {
        assertFalse(AuditVerification.of(AuditChainStatus.ENTRIES_MISSING_AT_END).isConsistent());
    }

    @Test
    public void isConsistent_AnchorMissing_ReturnsFalse() {
        assertFalse(AuditVerification.of(AuditChainStatus.ANCHOR_MISSING).isConsistent());
    }
}
