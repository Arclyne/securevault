package mx.uv.fei.securevault.proxy.listener;


public final class ListenerConfig {

    private final String listenHost;
    private final int listenPort;
    private final int threadCount;
    private final int maxConnectionsPerIp;
    private final int requestsPerSecond;
    private final int requestBurst;
    private final int maxLineBytes;
    private final int maxLargeRequests;
    private final int requestTimeoutMillis;

    public ListenerConfig(String listenHost, int listenPort, int threadCount, int maxConnectionsPerIp,
                          int requestsPerSecond, int requestBurst, int maxLineBytes, int maxLargeRequests,
                          int requestTimeoutMillis) {
        this.listenHost = listenHost;
        this.listenPort = listenPort;
        this.threadCount = threadCount;
        this.maxConnectionsPerIp = maxConnectionsPerIp;
        this.requestsPerSecond = requestsPerSecond;
        this.requestBurst = requestBurst;
        this.maxLineBytes = maxLineBytes;
        this.maxLargeRequests = maxLargeRequests;
        this.requestTimeoutMillis = requestTimeoutMillis;
    }

    public String getListenHost() {
        return listenHost;
    }

    public int getListenPort() {
        return listenPort;
    }

    public int getThreadCount() {
        return threadCount;
    }

    public int getMaxConnectionsPerIp() {
        return maxConnectionsPerIp;
    }

    public int getRequestsPerSecond() {
        return requestsPerSecond;
    }

    public int getRequestBurst() {
        return requestBurst;
    }

    public int getMaxLineBytes() {
        return maxLineBytes;
    }

    public int getMaxLargeRequests() {
        return maxLargeRequests;
    }

    public int getRequestTimeoutMillis() {
        return requestTimeoutMillis;
    }
}
