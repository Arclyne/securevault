package mx.uv.fei.securevault.core.audit;


import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Arrays;
import java.util.Optional;

import org.junit.jupiter.api.Test;


public class AuditEntryEncoderTest {

    private static final String EMPTY_USER = "";
    private static final String SHIFTED_IP_LEFT = "10.0.0.1";
    private static final String SHIFTED_IP_RIGHT = "10.0.0.";
    private static final String SHIFTED_DETAIL_LEFT = "detail";
    private static final String SHIFTED_DETAIL_RIGHT = "1detail";

    private final AuditEntryEncoder encoder = new AuditEntryEncoder();

    @Test
    public void encode_AbsentUserAndEmptyUser_ProduceDifferentBytes() {
        byte[] absentUser = encoder.encode(entry(Optional.empty(), SHIFTED_IP_LEFT, SHIFTED_DETAIL_LEFT),
                AuditEntryHasher.GENESIS_HASH);
        byte[] emptyUser = encoder.encode(entry(Optional.of(EMPTY_USER), SHIFTED_IP_LEFT, SHIFTED_DETAIL_LEFT),
                AuditEntryHasher.GENESIS_HASH);

        assertFalse(Arrays.equals(absentUser, emptyUser));
    }

    @Test
    public void encode_CharacterShiftedBetweenFields_ProducesDifferentBytes() {
        byte[] original = encoder.encode(entry(Optional.empty(), SHIFTED_IP_LEFT, SHIFTED_DETAIL_LEFT),
                AuditEntryHasher.GENESIS_HASH);
        byte[] shifted = encoder.encode(entry(Optional.empty(), SHIFTED_IP_RIGHT, SHIFTED_DETAIL_RIGHT),
                AuditEntryHasher.GENESIS_HASH);

        assertFalse(Arrays.equals(original, shifted));
    }

    private AuditLogEntry entry(Optional<String> user, String sourceIp, String detail) {
        return new AuditLogEntry(TestAuditEntries.TIMESTAMP, user, sourceIp, AuditAction.REQUEST_REJECTED,
                AuditResult.DENIED, detail);
    }
}
