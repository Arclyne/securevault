package mx.uv.fei.securevault.client.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.Optional;

import mx.uv.fei.securevault.client.domain.AuditedOrder;
import mx.uv.fei.securevault.client.domain.IntegrityReport;
import org.junit.jupiter.api.Test;


class IntegrityAlertTextTest {

    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";

    @Test
    void summaryOf_IntactReport_SaysVerified() {
        IntegrityReport report = new IntegrityReport("INTACT", true, Optional.empty(), Collections.emptyList(), true, 0L);

        assertTrue(IntegrityAlertText.summaryOf(report).startsWith("El servidor reporta"));
    }

    @Test
    void summaryOf_AlteredEntry_NamesBrokenEntry() {
        IntegrityReport report = new IntegrityReport("ENTRY_ALTERED", false, Optional.of(12L),
                Collections.emptyList(), true, 0L);

        assertTrue(IntegrityAlertText.summaryOf(report).contains("#12"));
    }

    @Test
    void summaryOf_AlteredEntry_StartsWithAlert() {
        IntegrityReport report = new IntegrityReport("ENTRY_ALTERED", false, Optional.of(12L),
                Collections.emptyList(), true, 0L);

        assertTrue(IntegrityAlertText.summaryOf(report).startsWith("ALERTA DE INTEGRIDAD"));
    }

    @Test
    void summaryOf_ChainNotRecorded_WarnsAboutRecord() {
        IntegrityReport report = new IntegrityReport("ENTRIES_MISSING_AT_END", false, Optional.empty(),
                Collections.emptyList(), false, 0L);

        assertTrue(IntegrityAlertText.summaryOf(report).contains("no quedó completa"));
    }

    @Test
    void summaryOf_EntriesMissingBefore_SaysRowsMissingBefore() {
        IntegrityReport report = new IntegrityReport("ENTRIES_MISSING_BEFORE", false, Optional.of(12L),
                Collections.emptyList(), true, 0L);

        assertTrue(IntegrityAlertText.summaryOf(report).contains("antes de la #12"));
    }

    @Test
    void chainTextOf_UnknownStatus_ShowsStatus() {
        assertTrue(IntegrityAlertText.chainTextOf("NEW_STATUS").endsWith("NEW_STATUS"));
    }

    @Test
    void reasonOf_InvalidSignature_ReturnsSpanishText() {
        AuditedOrder order = new AuditedOrder(7L, FOLIO, false, "INVALID_SIGNATURE");

        assertEquals("La firma del solicitante no es válida", IntegrityAlertText.reasonOf(order));
    }

    @Test
    void reasonOf_CorrectOrder_ReturnsEmptyText() {
        AuditedOrder order = new AuditedOrder(7L, FOLIO, true, null);

        assertEquals("", IntegrityAlertText.reasonOf(order));
    }

    @Test
    void folioOf_UnreadableRow_ShowsRowId() {
        AuditedOrder order = new AuditedOrder(7L, null, false, "UNREADABLE_ROW");

        assertEquals("id=7", IntegrityAlertText.folioOf(order));
    }

    @Test
    void verdictOf_CorruptOrder_ReturnsAltered() {
        AuditedOrder order = new AuditedOrder(7L, FOLIO, false, "INVALID_SIGNATURE");

        assertEquals("Alterada", IntegrityAlertText.verdictOf(order));
    }
}
