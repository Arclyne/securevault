package mx.uv.fei.securevault.core.protocol;


import java.security.SecureRandom;


public final class TraceIdGenerator {

    public static final int TRACE_ID_BYTES = 4;
    private static final String HEX_BYTE_FORMAT = "%02X";

    private final SecureRandom random = new SecureRandom();

    public String next() {
        byte[] bytes = new byte[TRACE_ID_BYTES];
        random.nextBytes(bytes);
        StringBuilder traceId = new StringBuilder();
        for (byte value : bytes) {
            traceId.append(String.format(HEX_BYTE_FORMAT, value));
        }

        return traceId.toString();
    }
}
