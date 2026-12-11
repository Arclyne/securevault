package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;


public class TraceIdGeneratorTest {

    private static final String EIGHT_HEX_DIGITS = "^[0-9A-F]{8}$";

    private final TraceIdGenerator generator = new TraceIdGenerator();

    @Test
    public void next_NewTraceId_HasEightHexDigits() {
        String traceId = generator.next();

        assertTrue(traceId.matches(EIGHT_HEX_DIGITS));
    }

    @Test
    public void next_TwoCalls_ReturnDifferentIds() {
        String first = generator.next();

        String second = generator.next();

        assertNotEquals(first, second);
    }
}
