package mx.uv.fei.securevault.proxy.listener;


import mx.uv.fei.securevault.proxy.forwarding.RequestDeadline;


final class ConnectionLimits {

    private final ConnectionLimiter connectionLimiter;
    private final RequestRateLimiter rateLimiter;
    private final LargeLineGate largeLineGate;
    private final int maxLineBytes;
    private final int requestTimeoutMillis;
    private final RequestDeadline writeDeadline;

    ConnectionLimits(ConnectionLimiter connectionLimiter, RequestRateLimiter rateLimiter, LargeLineGate largeLineGate,
                     int maxLineBytes, int requestTimeoutMillis, RequestDeadline writeDeadline) {
        this.connectionLimiter = connectionLimiter;
        this.rateLimiter = rateLimiter;
        this.largeLineGate = largeLineGate;
        this.maxLineBytes = maxLineBytes;
        this.requestTimeoutMillis = requestTimeoutMillis;
        this.writeDeadline = writeDeadline;
    }

    ConnectionLimiter getConnectionLimiter() {
        return connectionLimiter;
    }

    RequestRateLimiter getRateLimiter() {
        return rateLimiter;
    }

    LargeLineGate getLargeLineGate() {
        return largeLineGate;
    }

    int getMaxLineBytes() {
        return maxLineBytes;
    }

    int getRequestTimeoutMillis() {
        return requestTimeoutMillis;
    }

    RequestDeadline getWriteDeadline() {
        return writeDeadline;
    }
}
