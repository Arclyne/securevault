package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;


public class AuditLogEntryTest {

    private static final String MULTILINE_DETAIL = "first\r\nsecond";
    private static final String SINGLE_LINE_DETAIL = "first  second";
    private static final char FILL_CHARACTER = 'x';
    private static final Instant NANOSECOND_TIMESTAMP = Instant.parse("2026-12-11T17:00:00.123456789Z");
    private static final Instant MILLISECOND_TIMESTAMP = Instant.parse("2026-12-11T17:00:00.123Z");

    @Test
    public void constructor_DetailWithLineBreaks_ReplacesThemWithSpaces() {
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(MULTILINE_DETAIL);

        assertEquals(SINGLE_LINE_DETAIL, entry.getDetail());
    }

    @Test
    public void constructor_LongDetail_TruncatesToMaximum() {
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(textOfLength(AuditLogEntry.MAX_DETAIL_LENGTH + 1));

        assertEquals(AuditLogEntry.MAX_DETAIL_LENGTH, entry.getDetail().length());
    }

    @Test
    public void constructor_NanosecondTimestamp_TruncatesToMilliseconds() {
        AuditLogEntry entry = new AuditLogEntry(NANOSECOND_TIMESTAMP, Optional.empty(), TestAuditEntries.SOURCE_IP,
                AuditAction.REQUEST_REJECTED, AuditResult.DENIED, TestAuditEntries.DETAIL);

        assertEquals(MILLISECOND_TIMESTAMP, entry.getTimestamp());
    }

    @Test
    public void constructor_DeniedResult_StoresDatabaseValue() {
        AuditLogEntry entry = TestAuditEntries.entryWithDetail(TestAuditEntries.DETAIL);

        assertEquals(AuditResult.DENIED.getDatabaseValue(), entry.getResult());
    }

    private String textOfLength(int length) {
        StringBuilder text = new StringBuilder();
        for (int index = 0; index < length; index++) {
            text.append(FILL_CHARACTER);
        }

        return text.toString();
    }
}
