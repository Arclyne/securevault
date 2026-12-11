package mx.uv.fei.securevault.core.network;


import java.util.concurrent.Semaphore;


public final class LargeLineGate {

    public static final long DEFAULT_WAIT_MILLIS = 1500L;

    private final Semaphore permits;
    private final long waitMillis;

    public LargeLineGate(int permitCount, long waitMillis) {
        this.permits = new Semaphore(permitCount, true);
        this.waitMillis = waitMillis;
    }

    public LargeLinePermit newPermit() {
        return new LargeLinePermit(permits, waitMillis);
    }
}
