package mx.uv.fei.securevault.proxy.listener;


import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;


public final class LargeLineGate {

    public static final long DEFAULT_WAIT_MILLIS = 1500L;
    private static final String INTERRUPTED_MESSAGE = "Interrupted while waiting for a large request slot";

    private final Semaphore permits;
    private final long waitMillis;
    private final Set<String> clientsHoldingPermit = new HashSet<>();

    public LargeLineGate(int permitCount, long waitMillis) {
        this.permits = new Semaphore(permitCount, true);
        this.waitMillis = waitMillis;
    }

    public LargeLinePermit newPermit(String clientIp) {
        return new LargeLinePermit(this, clientIp);
    }

    boolean tryEnter(String clientIp) throws LargeLineBusyException {
        boolean entered = false;
        if (claimClient(clientIp)) {
            entered = tryAcquirePermit();
            if (!entered) {
                releaseClient(clientIp);
            }
        }

        return entered;
    }

    void leave(String clientIp) {
        permits.release();
        releaseClient(clientIp);
    }

    private synchronized boolean claimClient(String clientIp) {
        return clientsHoldingPermit.add(clientIp);
    }

    private synchronized void releaseClient(String clientIp) {
        clientsHoldingPermit.remove(clientIp);
    }

    private boolean tryAcquirePermit() throws LargeLineBusyException {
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
