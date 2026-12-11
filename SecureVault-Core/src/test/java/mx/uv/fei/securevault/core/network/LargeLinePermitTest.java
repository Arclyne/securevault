package mx.uv.fei.securevault.core.network;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;


public class LargeLinePermitTest {

    private static final int ONE_PERMIT = 1;
    private static final int TWO_PERMITS = 2;
    private static final long SHORT_WAIT_MILLIS = 50L;

    @AfterEach
    public void clearInterruptFlag() {
        Thread.interrupted();
    }

    @Test
    public void acquire_FreeGate_Succeeds() {
        LargeLinePermit permit = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS).newPermit();

        assertDoesNotThrow(permit::acquire);
    }

    @Test
    public void acquire_GateExhausted_ThrowsLargeLineBusyException() throws Exception {
        LargeLineGate gate = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS);
        gate.newPermit().acquire();
        LargeLinePermit waiting = gate.newPermit();

        assertThrows(LargeLineBusyException.class, waiting::acquire);
    }

    @Test
    public void release_AfterAcquire_LetsAnotherPermitAcquire() throws Exception {
        LargeLineGate gate = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS);
        LargeLinePermit first = gate.newPermit();
        first.acquire();
        first.release();
        LargeLinePermit second = gate.newPermit();

        assertDoesNotThrow(second::acquire);
    }

    @Test
    public void release_CalledTwice_ReturnsOnlyOnePermit() throws Exception {
        LargeLineGate gate = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS);
        LargeLinePermit first = gate.newPermit();
        first.acquire();
        first.release();
        first.release();
        gate.newPermit().acquire();
        LargeLinePermit third = gate.newPermit();

        assertThrows(LargeLineBusyException.class, third::acquire);
    }

    @Test
    public void release_WithoutAcquire_ReturnsNoPermit() throws Exception {
        LargeLineGate gate = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS);
        gate.newPermit().release();
        gate.newPermit().acquire();
        LargeLinePermit extra = gate.newPermit();

        assertThrows(LargeLineBusyException.class, extra::acquire);
    }

    @Test
    public void acquire_CalledTwice_HoldsOnePermit() throws Exception {
        LargeLineGate gate = new LargeLineGate(TWO_PERMITS, SHORT_WAIT_MILLIS);
        LargeLinePermit first = gate.newPermit();
        first.acquire();
        first.acquire();
        LargeLinePermit second = gate.newPermit();

        assertDoesNotThrow(second::acquire);
    }

    @Test
    public void acquire_ThreadInterrupted_ThrowsLargeLineBusyException() {
        LargeLinePermit permit = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS).newPermit();
        Thread.currentThread().interrupt();

        assertThrows(LargeLineBusyException.class, permit::acquire);
    }

    @Test
    public void acquire_ThreadInterrupted_RestoresInterruptFlag() {
        LargeLinePermit permit = new LargeLineGate(ONE_PERMIT, SHORT_WAIT_MILLIS).newPermit();
        Thread.currentThread().interrupt();

        boolean interrupted = interruptedAfterRejection(permit);

        assertTrue(interrupted);
    }

    private boolean interruptedAfterRejection(LargeLinePermit permit) {
        boolean rejected;
        try {
            permit.acquire();
            rejected = false;
        } catch (LargeLineBusyException e) {
            rejected = true;
        }

        return rejected && Thread.currentThread().isInterrupted();
    }
}
