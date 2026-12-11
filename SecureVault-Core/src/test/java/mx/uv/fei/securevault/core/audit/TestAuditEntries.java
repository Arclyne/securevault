package mx.uv.fei.securevault.core.audit;


import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import javax.crypto.SecretKey;

import mx.uv.fei.securevault.core.protocol.TestProxySigner;


public final class TestAuditEntries {

    public static final Instant TIMESTAMP = Instant.parse("2026-12-11T17:00:00.123Z");
    public static final String USER = "auditor01";
    public static final String SOURCE_IP = "192.168.1.30";
    public static final String DETAIL = "category=INTEGRITY traceId=0A1B2C3D";

    private TestAuditEntries() {
    }

    public static SecretKey key() {
        return TestProxySigner.key();
    }

    public static AuditLogEntry entryWithDetail(String detail) {
        return new AuditLogEntry(TIMESTAMP, Optional.of(USER), SOURCE_IP, AuditAction.REQUEST_REJECTED,
                AuditResult.DENIED, detail);
    }

    public static List<AuditLogRecord> chainOf(int size) throws GeneralSecurityException {
        AuditEntryHasher hasher = new AuditEntryHasher(key());
        List<AuditLogRecord> records = new ArrayList<>();
        String previousHash = AuditEntryHasher.GENESIS_HASH;
        for (int index = 0; index < size; index++) {
            AuditLogEntry entry = entryWithDetail(DETAIL + index);
            String currentHash = hasher.hash(entry, previousHash);
            records.add(new AuditLogRecord(index + 1, entry, previousHash, currentHash));
            previousHash = currentHash;
        }

        return records;
    }
}
