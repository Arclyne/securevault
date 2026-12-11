package mx.uv.fei.securevault.proxy.forwarding;


import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class RequestDeadline {

    private static final Logger log = LoggerFactory.getLogger(RequestDeadline.class);
    private static final String CLOSE_FAILED_LOG = "Could not close a Core connection past its deadline: {}";

    private final ScheduledExecutorService scheduler;
    private final int deadlineMillis;

    public RequestDeadline(ScheduledExecutorService scheduler, int deadlineMillis) {
        this.scheduler = scheduler;
        this.deadlineMillis = deadlineMillis;
    }

    public ScheduledFuture<?> guard(Socket socket) {
        return scheduler.schedule(() -> closeQuietly(socket), deadlineMillis, TimeUnit.MILLISECONDS);
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            log.warn(CLOSE_FAILED_LOG, e.getMessage());
        }
    }
}
