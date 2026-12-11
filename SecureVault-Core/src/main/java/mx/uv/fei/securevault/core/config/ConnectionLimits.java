package mx.uv.fei.securevault.core.config;


public final class ConnectionLimits {

    private final int threadCount;
    private final int maxLineBytes;
    private final int readTimeoutMillis;

    public ConnectionLimits(int threadCount, int maxLineBytes, int readTimeoutMillis) {
        this.threadCount = threadCount;
        this.maxLineBytes = maxLineBytes;
        this.readTimeoutMillis = readTimeoutMillis;
    }

    public int getThreadCount() {
        return threadCount;
    }

    public int getMaxLineBytes() {
        return maxLineBytes;
    }

    public int getReadTimeoutMillis() {
        return readTimeoutMillis;
    }
}
