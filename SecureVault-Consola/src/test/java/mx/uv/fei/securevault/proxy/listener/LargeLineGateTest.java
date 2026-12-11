package mx.uv.fei.securevault.proxy.listener;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;


class LargeLineGateTest {

    private static final int PERMITS = 2;
    private static final long NO_WAIT_MILLIS = 0L;
    private static final String CLIENT_IP = "192.168.1.40";
    private static final String OTHER_CLIENT_IP = "192.168.1.41";
    private static final String THIRD_CLIENT_IP = "192.168.1.42";

    private final LargeLineGate gate = new LargeLineGate(PERMITS, NO_WAIT_MILLIS);

    @Test
    void tryEnter_FreeGate_ReturnsTrue() throws LargeLineBusyException {
        boolean entered = gate.tryEnter(CLIENT_IP);

        assertTrue(entered);
    }

    @Test
    void tryEnter_SameClientAlreadyInside_ReturnsFalse() throws LargeLineBusyException {
        gate.tryEnter(CLIENT_IP);

        boolean entered = gate.tryEnter(CLIENT_IP);

        assertFalse(entered);
    }

    @Test
    void tryEnter_OtherClientInside_ReturnsTrue() throws LargeLineBusyException {
        gate.tryEnter(OTHER_CLIENT_IP);

        boolean entered = gate.tryEnter(CLIENT_IP);

        assertTrue(entered);
    }

    @Test
    void tryEnter_AllPermitsTaken_ReturnsFalse() throws LargeLineBusyException {
        gate.tryEnter(OTHER_CLIENT_IP);
        gate.tryEnter(THIRD_CLIENT_IP);

        boolean entered = gate.tryEnter(CLIENT_IP);

        assertFalse(entered);
    }

    @Test
    void tryEnter_AllPermitsTaken_DoesNotKeepClientClaim() throws LargeLineBusyException {
        gate.tryEnter(OTHER_CLIENT_IP);
        gate.tryEnter(THIRD_CLIENT_IP);
        gate.tryEnter(CLIENT_IP);
        gate.leave(OTHER_CLIENT_IP);

        boolean entered = gate.tryEnter(CLIENT_IP);

        assertTrue(entered);
    }

    @Test
    void tryEnter_AfterLeave_ReturnsTrue() throws LargeLineBusyException {
        gate.tryEnter(CLIENT_IP);
        gate.leave(CLIENT_IP);

        boolean entered = gate.tryEnter(CLIENT_IP);

        assertTrue(entered);
    }
}
