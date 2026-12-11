package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;


public class AuditChainVerifierTest {

    private static final int CHAIN_SIZE = 4;
    private static final int THIRD_INDEX = 2;
    private static final int SECOND_INDEX = 1;
    private static final int FIRST_INDEX = 0;
    private static final long FORGED_ID = 99L;
    private static final String TAMPERED_DETAIL = "category=INTERNAL traceId=FFFFFFFF";

    private final AuditChainVerifier verifier = new AuditChainVerifier(new AuditEntryHasher(TestAuditEntries.key()));

    @Test
    public void verify_IntactChainWithAnchor_ReturnsIntact() throws Exception {
        List<AuditLogRecord> records = TestAuditEntries.chainOf(CHAIN_SIZE);

        AuditVerification verification = verifier.verify(records, anchorOf(records));

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void verify_AlteredDetail_ReportsAlteredEntryId() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        records.set(THIRD_INDEX, withDetail(records.get(THIRD_INDEX), TAMPERED_DETAIL));

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(Optional.of(records.get(THIRD_INDEX).getId()), verification.getBrokenEntryId());
    }

    @Test
    public void verify_MiddleEntryDeleted_ReportsNextEntryId() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        AuditLogRecord nextRecord = records.get(THIRD_INDEX);
        records.remove(SECOND_INDEX);

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(Optional.of(nextRecord.getId()), verification.getBrokenEntryId());
    }

    @Test
    public void verify_MiddleEntryDeleted_ReportsEntriesMissingBefore() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        records.remove(SECOND_INDEX);

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ENTRIES_MISSING_BEFORE, verification.getStatus());
    }

    @Test
    public void verify_AlteredDetail_ReportsEntryAltered() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        records.set(THIRD_INDEX, withDetail(records.get(THIRD_INDEX), TAMPERED_DETAIL));

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ENTRY_ALTERED, verification.getStatus());
    }

    @Test
    public void verify_UnreadableEntry_ReportsItsId() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        AuditLogRecord original = records.get(THIRD_INDEX);
        records.set(THIRD_INDEX, AuditLogRecord.unreadable(original.getId(), original.getPreviousHash(),
                original.getCurrentHash()));

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(Optional.of(original.getId()), verification.getBrokenEntryId());
    }

    @Test
    public void verify_UnreadableEntryWithoutHashes_ReportsEntryAltered() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        records.set(THIRD_INDEX, AuditLogRecord.unreadable(records.get(THIRD_INDEX).getId(), null, null));

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ENTRY_ALTERED, verification.getStatus());
    }

    @Test
    public void verify_ForgedEntryInserted_ReportsEntryAltered() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        AuditLogRecord copied = records.get(SECOND_INDEX);
        records.add(THIRD_INDEX, withDetail(new AuditLogRecord(FORGED_ID, copied.getEntry(), copied.getCurrentHash(),
                copied.getCurrentHash()), TAMPERED_DETAIL));

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ENTRY_ALTERED, verification.getStatus());
    }

    @Test
    public void verify_AnchorTwoEntriesBehind_ReportsAnchorStale() throws Exception {
        List<AuditLogRecord> records = TestAuditEntries.chainOf(CHAIN_SIZE);
        Optional<String> anchor = Optional.of(records.get(SECOND_INDEX).getCurrentHash());

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ANCHOR_STALE, verification.getStatus());
    }

    @Test
    public void verify_FirstEntryDeleted_ReportsNewFirstEntryId() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        records.remove(FIRST_INDEX);

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(Optional.of(records.get(FIRST_INDEX).getId()), verification.getBrokenEntryId());
    }

    @Test
    public void verify_LastEntryDeleted_ReportsEntriesMissingAtEnd() throws Exception {
        List<AuditLogRecord> records = new ArrayList<>(TestAuditEntries.chainOf(CHAIN_SIZE));
        Optional<String> anchor = anchorOf(records);
        records.remove(records.size() - 1);

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ENTRIES_MISSING_AT_END, verification.getStatus());
    }

    @Test
    public void verify_TableEmptiedWithAnchor_ReportsEntriesMissingAtEnd() throws Exception {
        Optional<String> anchor = anchorOf(TestAuditEntries.chainOf(CHAIN_SIZE));

        AuditVerification verification = verifier.verify(Collections.emptyList(), anchor);

        assertEquals(AuditChainStatus.ENTRIES_MISSING_AT_END, verification.getStatus());
    }

    @Test
    public void verify_AnchorOneEntryBehind_ReportsAnchorBehind() throws Exception {
        List<AuditLogRecord> records = TestAuditEntries.chainOf(CHAIN_SIZE);
        Optional<String> anchor = Optional.of(records.get(records.size() - 1).getPreviousHash());

        AuditVerification verification = verifier.verify(records, anchor);

        assertEquals(AuditChainStatus.ANCHOR_BEHIND, verification.getStatus());
    }

    @Test
    public void verifyFrom_SuffixOfChain_ReturnsIntact() throws Exception {
        List<AuditLogRecord> records = TestAuditEntries.chainOf(CHAIN_SIZE);
        List<AuditLogRecord> suffix = records.subList(THIRD_INDEX, records.size());

        AuditVerification verification = verifier.verifyFrom(suffix.get(FIRST_INDEX).getPreviousHash(), suffix,
                anchorOf(records));

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    @Test
    public void verify_RecordsWithoutAnchor_ReportsAnchorMissing() throws Exception {
        List<AuditLogRecord> records = TestAuditEntries.chainOf(CHAIN_SIZE);

        AuditVerification verification = verifier.verify(records, Optional.empty());

        assertEquals(AuditChainStatus.ANCHOR_MISSING, verification.getStatus());
    }

    @Test
    public void verify_EmptyTableWithoutAnchor_ReturnsIntact() throws Exception {
        AuditVerification verification = verifier.verify(Collections.emptyList(), Optional.empty());

        assertEquals(AuditChainStatus.INTACT, verification.getStatus());
    }

    private Optional<String> anchorOf(List<AuditLogRecord> records) {
        return Optional.of(records.get(records.size() - 1).getCurrentHash());
    }

    private AuditLogRecord withDetail(AuditLogRecord record, String detail) {
        AuditLogEntry original = record.getEntry();
        AuditLogEntry tampered = new AuditLogEntry(original.getTimestamp(), original.getUser(),
                original.getSourceIp(), original.getAction(), original.getResult(), detail);

        return new AuditLogRecord(record.getId(), tampered, record.getPreviousHash(), record.getCurrentHash());
    }
}
