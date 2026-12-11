package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.ZoneOffset;
import java.util.Optional;

import mx.uv.fei.securevault.core.protocol.AuditFailureException;
import mx.uv.fei.securevault.core.protocol.ChainReport;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.Test;


public class AuditChainCheckerTest {

    private static final long BROKEN_ENTRY_ID = 12L;
    private static final AuditVerification ALTERED = AuditVerification.alteredAt(BROKEN_ENTRY_ID);
    private static final AuditVerification INTACT = AuditVerification.of(AuditChainStatus.INTACT);
    private static final AuditVerification MISSING_AT_END =
            AuditVerification.of(AuditChainStatus.ENTRIES_MISSING_AT_END);
    private static final Clock CLOCK = Clock.fixed(TestAuditEntries.TIMESTAMP, ZoneOffset.UTC);

    private final SessionClaims auditor = TestSessions.auditorClaims(TestAuditEntries.TIMESTAMP);
    private final RecordingAuditAppender appender = new RecordingAuditAppender();

    @Test
    public void verifyChain_AlteredEntry_ReportsAlteredStatus() throws Exception {
        ChainReport report = recordingChecker(ALTERED).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertEquals(AuditChainStatus.ENTRY_ALTERED.name(), report.getStatus());
    }

    @Test
    public void verifyChain_AlteredEntry_ReportsBrokenEntryId() throws Exception {
        ChainReport report = recordingChecker(ALTERED).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertEquals(Optional.of(BROKEN_ENTRY_ID), report.getBrokenEntryId());
    }

    @Test
    public void verifyChain_AlteredEntry_ReportsInconsistent() throws Exception {
        ChainReport report = recordingChecker(ALTERED).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertFalse(report.isConsistent());
    }

    @Test
    public void verifyChain_AlteredEntry_RecordsFailure() throws Exception {
        recordingChecker(ALTERED).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertEquals(AuditResult.FAILURE.getDatabaseValue(), appender.onlyEntry().getResult());
    }

    @Test
    public void verifyChain_IntactChain_RecordsVerification() throws Exception {
        recordingChecker(INTACT).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertEquals(AuditAction.AUDIT_CHAIN_VERIFIED.getDatabaseValue(), appender.onlyEntry().getAction());
    }

    @Test
    public void verifyChain_IntactChain_ReportsRecorded() throws Exception {
        ChainReport report = recordingChecker(INTACT).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertTrue(report.isRecorded());
    }

    @Test
    public void verifyChain_BrokenTailThatCannotBeRecorded_StillReportsStatus() throws Exception {
        ChainReport report = refusingChecker(MISSING_AT_END).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertEquals(AuditChainStatus.ENTRIES_MISSING_AT_END.name(), report.getStatus());
    }

    @Test
    public void verifyChain_BrokenTailThatCannotBeRecorded_ReportsNotRecorded() throws Exception {
        ChainReport report = refusingChecker(MISSING_AT_END).verifyChain(auditor, TestAuditEntries.SOURCE_IP);

        assertFalse(report.isRecorded());
    }

    @Test
    public void verifyChain_IntactChainThatCannotBeRecorded_ThrowsAuditFailure() {
        AuditChainChecker checker = refusingChecker(INTACT);

        assertThrows(AuditFailureException.class, () -> checker.verifyChain(auditor, TestAuditEntries.SOURCE_IP));
    }

    private AuditChainChecker recordingChecker(AuditVerification verification) {
        return new AuditChainChecker(() -> verification, new AuditLog(appender, CLOCK));
    }

    private static AuditChainChecker refusingChecker(AuditVerification verification) {
        return new AuditChainChecker(() -> verification, new AuditLog(new RefusingAuditAppender(), CLOCK));
    }
}
