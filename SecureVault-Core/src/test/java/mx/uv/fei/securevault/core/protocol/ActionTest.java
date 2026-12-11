package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;


public class ActionTest {

    private static final String PING_VALUE = "PING";
    private static final String LOWERCASE_PING_VALUE = "ping";
    private static final String UNKNOWN_VALUE = "DELETE_ALL";

    @Test
    public void fromProtocolValue_KnownValue_ReturnsAction() {
        Action action = Action.fromProtocolValue(PING_VALUE).get();

        assertEquals(Action.PING, action);
    }

    @Test
    public void fromProtocolValue_UnknownValue_ReturnsEmpty() {
        boolean found = Action.fromProtocolValue(UNKNOWN_VALUE).isPresent();

        assertFalse(found);
    }

    @Test
    public void fromProtocolValue_DifferentCase_ReturnsEmpty() {
        boolean found = Action.fromProtocolValue(LOWERCASE_PING_VALUE).isPresent();

        assertFalse(found);
    }
}
