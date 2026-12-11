package mx.uv.fei.securevault.proxy.listener;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;


class ConnectionLimiterTest {

    private static final int MAX_CONNECTIONS = 2;
    private static final String CLIENT_IP = "192.168.1.40";
    private static final String OTHER_CLIENT_IP = "192.168.1.41";

    private final ConnectionLimiter limiter = new ConnectionLimiter(MAX_CONNECTIONS);

    @Test
    void tryOpen_BelowLimit_ReturnsTrue() {
        limiter.tryOpen(CLIENT_IP);

        boolean allowed = limiter.tryOpen(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void tryOpen_AtLimit_ReturnsFalse() {
        limiter.tryOpen(CLIENT_IP);
        limiter.tryOpen(CLIENT_IP);

        boolean allowed = limiter.tryOpen(CLIENT_IP);

        assertFalse(allowed);
    }

    @Test
    void tryOpen_OtherClientAtLimit_ReturnsTrue() {
        limiter.tryOpen(OTHER_CLIENT_IP);
        limiter.tryOpen(OTHER_CLIENT_IP);

        boolean allowed = limiter.tryOpen(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void tryOpen_AfterClose_ReturnsTrue() {
        limiter.tryOpen(CLIENT_IP);
        limiter.tryOpen(CLIENT_IP);
        limiter.close(CLIENT_IP);

        boolean allowed = limiter.tryOpen(CLIENT_IP);

        assertTrue(allowed);
    }

    @Test
    void close_LastConnection_ForgetsClient() {
        limiter.tryOpen(CLIENT_IP);

        limiter.close(CLIENT_IP);

        assertEquals(0, limiter.openCount(CLIENT_IP));
    }
}
