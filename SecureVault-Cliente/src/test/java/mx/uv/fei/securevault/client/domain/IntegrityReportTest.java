package mx.uv.fei.securevault.client.domain;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;


class IntegrityReportTest {

    private static final String INTACT = "INTACT";

    @Test
    void isCompromised_IntactChainAndCorrectOrders_ReturnsFalse() {
        IntegrityReport report = new IntegrityReport(INTACT, true, Optional.empty(), orders(true), true, 0L);

        assertFalse(report.isCompromised());
    }

    @Test
    void isCompromised_AlteredEntry_ReturnsTrue() {
        IntegrityReport report = new IntegrityReport("ENTRY_ALTERED", false, Optional.of(12L), orders(true), true, 0L);

        assertTrue(report.isCompromised());
    }

    @Test
    void isCompromised_AnchorBehind_ReturnsTrue() {
        IntegrityReport report = new IntegrityReport("ANCHOR_BEHIND", true, Optional.empty(), orders(true), true, 0L);

        assertTrue(report.isCompromised());
    }

    @Test
    void isCompromised_CorruptOrder_ReturnsTrue() {
        IntegrityReport report = new IntegrityReport(INTACT, true, Optional.empty(), orders(false), true, 0L);

        assertTrue(report.isCompromised());
    }

    @Test
    void isCompromised_IntactButInconsistentChain_ReturnsTrue() {
        IntegrityReport report = new IntegrityReport(INTACT, false, Optional.empty(), orders(true), true, 0L);

        assertTrue(report.isCompromised());
    }

    @Test
    void isFullyRecorded_CorruptOrderNotRecorded_ReturnsFalse() {
        IntegrityReport report = new IntegrityReport(INTACT, true, Optional.empty(), orders(false), true, 0L);

        assertFalse(report.isFullyRecorded());
    }

    private static List<AuditedOrder> orders(boolean correct) {
        return Collections.singletonList(new AuditedOrder(7L, "folio", correct, correct ? null : "INVALID_SIGNATURE"));
    }
}
