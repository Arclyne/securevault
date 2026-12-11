package mx.uv.fei.securevault.proxy.listener;


import java.util.HashMap;
import java.util.Map;


public final class ConnectionLimiter {

    private final int maxConnectionsPerIp;
    private final Map<String, Integer> openConnections = new HashMap<>();

    public ConnectionLimiter(int maxConnectionsPerIp) {
        this.maxConnectionsPerIp = maxConnectionsPerIp;
    }

    public synchronized boolean tryOpen(String clientIp) {
        int current = openConnections.getOrDefault(clientIp, 0);
        boolean allowed = current < maxConnectionsPerIp;
        if (allowed) {
            openConnections.put(clientIp, current + 1);
        }

        return allowed;
    }

    public synchronized void close(String clientIp) {
        int remaining = openConnections.getOrDefault(clientIp, 0) - 1;
        if (remaining > 0) {
            openConnections.put(clientIp, remaining);
        } else {
            openConnections.remove(clientIp);
        }
    }

    public synchronized int openCount(String clientIp) {
        return openConnections.getOrDefault(clientIp, 0);
    }
}
