package mx.uv.fei.securevault.core.network;


import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;


public final class LargeLinePermit {

    private static final String BUSY_MESSAGE = "Too many large requests in progress";
    private static final String INTERRUPTED_MESSAGE = "Interrupted while waiting for a large request slot";

    private final Semaphore permits;
    private final long waitMillis;
    private boolean held;

    LargeLinePermit(Semaphore permits, long waitMillis) {
        this.permits = permits;
        this.waitMillis = waitMillis;
    }

    public void acquire() throws LargeLineBusyException {
        if (!held) {
            held = tryAcquire();
        }
        if (!held) {
            throw new LargeLineBusyException(BUSY_MESSAGE);
        }
    }

    public void release() {
        if (held) {
            held = false;
            permits.release();
        }
    }

    private boolean tryAcquire() throws LargeLineBusyException {
        boolean acquired;
        try {
            acquired = permits.tryAcquire(waitMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LargeLineBusyException(INTERRUPTED_MESSAGE, e);
        }

        return acquired;
    }
}
