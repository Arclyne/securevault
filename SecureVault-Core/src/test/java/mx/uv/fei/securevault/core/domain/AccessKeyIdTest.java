package mx.uv.fei.securevault.core.domain;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;


public class AccessKeyIdTest {

    private static final String VALID_VALUE = "proxy-01";
    private static final String SHORT_VALUE = "px";
    private static final String VALUE_WITH_SPACE = "proxy 01";
    private static final String VALUE_WITH_NEWLINE = "proxy-01\nadmin";

    @Test
    public void of_ValidValue_KeepsValue() throws Exception {
        AccessKeyId accessKeyId = AccessKeyId.of(VALID_VALUE);

        assertEquals(VALID_VALUE, accessKeyId.getValue());
    }

    @Test
    public void of_ShortValue_ThrowsInvalidDomainValueException() {
        assertThrows(InvalidDomainValueException.class, () -> AccessKeyId.of(SHORT_VALUE));
    }

    @Test
    public void of_ValueWithSpace_ThrowsInvalidDomainValueException() {
        assertThrows(InvalidDomainValueException.class, () -> AccessKeyId.of(VALUE_WITH_SPACE));
    }

    @Test
    public void of_ValueWithNewline_ThrowsInvalidDomainValueException() {
        assertThrows(InvalidDomainValueException.class, () -> AccessKeyId.of(VALUE_WITH_NEWLINE));
    }

    @Test
    public void of_NullValue_ThrowsInvalidDomainValueException() {
        assertThrows(InvalidDomainValueException.class, () -> AccessKeyId.of(null));
    }

    @Test
    public void equals_SameValue_ReturnsTrue() throws Exception {
        AccessKeyId first = AccessKeyId.of(VALID_VALUE);

        AccessKeyId second = AccessKeyId.of(VALID_VALUE);

        assertEquals(first, second);
    }
}
