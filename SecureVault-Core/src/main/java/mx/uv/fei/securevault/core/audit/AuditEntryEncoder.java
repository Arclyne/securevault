package mx.uv.fei.securevault.core.audit;


import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Optional;


public final class AuditEntryEncoder {

    private static final int ABSENT_MARKER = 0;
    private static final int PRESENT_MARKER = 1;

    public byte[] encode(AuditLogEntry entry, String previousHash) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        writeBytes(output, ByteBuffer.allocate(Long.BYTES).putLong(entry.getTimestamp().toEpochMilli()).array());
        writeOptionalField(output, entry.getUser());
        writeField(output, entry.getSourceIp());
        writeField(output, entry.getAction());
        writeField(output, entry.getResult());
        writeField(output, entry.getDetail());
        writeField(output, previousHash);

        return output.toByteArray();
    }

    private void writeOptionalField(ByteArrayOutputStream output, Optional<String> value) {
        output.write(value.isPresent() ? PRESENT_MARKER : ABSENT_MARKER);
        value.ifPresent(text -> writeField(output, text));
    }

    private void writeField(ByteArrayOutputStream output, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        writeBytes(output, ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
        writeBytes(output, bytes);
    }

    private void writeBytes(ByteArrayOutputStream output, byte[] bytes) {
        output.write(bytes, 0, bytes.length);
    }
}
