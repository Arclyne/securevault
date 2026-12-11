package mx.uv.fei.securevault.proxy.listener;


import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Clock;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import mx.uv.fei.securevault.proxy.forwarding.RequestDeadline;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class ClientListener {

    private static final Logger log = LoggerFactory.getLogger(ClientListener.class);
    private static final int BACKLOG = 50;
    private static final long IDLE_THREAD_SECONDS = 0L;
    private static final long SHUTDOWN_WAIT_SECONDS = 5L;
    private static final long ACCEPT_RETRY_DELAY_MILLIS = 200L;
    private static final String LISTENING_LOG = "Listening for clients on {}:{}";
    private static final String STOPPED_LOG = "Client listener stopped";
    private static final String CLOSE_ERROR_LOG = "Error while closing the client port: {}";
    private static final String ACCEPT_ERROR_LOG = "Could not accept a client connection: {}";
    private static final String TOO_MANY_CONNECTIONS_LOG = "Too many connections from {}, closing the new one";
    private static final String WORKER_THREAD_NAME = "client-worker";
    private static final String DEADLINE_THREAD_NAME = "client-write-deadline";
    private static final String SATURATED_LOG = "Proxy saturated, closing connection from {}";

    private final ServerSocket serverSocket;
    private final ThreadPoolExecutor workers;
    private final ClientRequestHandler requestHandler;
    private final ConnectionLimits limits;
    private final ScheduledThreadPoolExecutor deadlineScheduler;

    private ClientListener(ServerSocket serverSocket, ListenerConfig config, ClientRequestHandler requestHandler,
                           Clock clock) {
        this.serverSocket = serverSocket;
        this.workers = new ThreadPoolExecutor(config.getThreadCount(), config.getThreadCount(), IDLE_THREAD_SECONDS,
                TimeUnit.SECONDS, new ArrayBlockingQueue<>(config.getThreadCount()), ClientListener::newWorkerThread);
        this.deadlineScheduler = new ScheduledThreadPoolExecutor(1, ClientListener::newDeadlineThread);
        this.deadlineScheduler.setRemoveOnCancelPolicy(true);
        this.requestHandler = requestHandler;
        this.limits = new ConnectionLimits(new ConnectionLimiter(config.getMaxConnectionsPerIp()),
                new RequestRateLimiter(clock, config.getRequestsPerSecond(), config.getRequestBurst()),
                new LargeLineGate(config.getMaxLargeRequests(), LargeLineGate.DEFAULT_WAIT_MILLIS),
                config.getMaxLineBytes(), config.getRequestTimeoutMillis(),
                new RequestDeadline(deadlineScheduler, config.getRequestTimeoutMillis()));
    }

    public static ClientListener open(ListenerConfig config, ClientRequestHandler requestHandler, Clock clock)
            throws IOException {
        ServerSocket serverSocket = new ServerSocket(config.getListenPort(), BACKLOG,
                InetAddress.getByName(config.getListenHost()));

        return new ClientListener(serverSocket, config, requestHandler, clock);
    }

    public int getLocalPort() {
        return serverSocket.getLocalPort();
    }

    public void serve() {
        log.info(LISTENING_LOG, serverSocket.getInetAddress().getHostAddress(), getLocalPort());
        while (!serverSocket.isClosed() && !Thread.currentThread().isInterrupted()) {
            acceptNextClient();
        }
    }

    public void stop() {
        try {
            serverSocket.close();
        } catch (IOException e) {
            log.warn(CLOSE_ERROR_LOG, e.getMessage());
        }
        workers.shutdown();
        awaitWorkers();
        deadlineScheduler.shutdownNow();
        log.info(STOPPED_LOG);
    }

    private static Thread newWorkerThread(Runnable task) {
        return newDaemonThread(task, WORKER_THREAD_NAME);
    }

    private static Thread newDeadlineThread(Runnable task) {
        return newDaemonThread(task, DEADLINE_THREAD_NAME);
    }

    private static Thread newDaemonThread(Runnable task, String name) {
        Thread thread = new Thread(task, name);
        thread.setDaemon(true);

        return thread;
    }

    private void acceptNextClient() {
        try {
            dispatch(serverSocket.accept());
        } catch (IOException e) {
            reportAcceptFailure(e);
        }
    }

    private void dispatch(Socket clientSocket) throws IOException {
        String clientIp = clientSocket.getInetAddress().getHostAddress();
        if (limits.getConnectionLimiter().tryOpen(clientIp)) {
            execute(clientSocket, clientIp);
        } else {
            log.warn(TOO_MANY_CONNECTIONS_LOG, clientIp);
            clientSocket.close();
        }
    }

    private void execute(Socket clientSocket, String clientIp) throws IOException {
        try {
            workers.execute(new ClientConnectionHandler(clientSocket, clientIp, requestHandler, limits));
        } catch (RejectedExecutionException e) {
            log.warn(SATURATED_LOG, clientIp);
            limits.getConnectionLimiter().close(clientIp);
            clientSocket.close();
        }
    }

    private void reportAcceptFailure(IOException failure) {
        if (!serverSocket.isClosed()) {
            log.warn(ACCEPT_ERROR_LOG, failure.getMessage());
            pauseBeforeRetry();
        }
    }

    private void pauseBeforeRetry() {
        try {
            Thread.sleep(ACCEPT_RETRY_DELAY_MILLIS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void awaitWorkers() {
        try {
            if (!workers.awaitTermination(SHUTDOWN_WAIT_SECONDS, TimeUnit.SECONDS)) {
                workers.shutdownNow();
            }
        } catch (InterruptedException e) {
            workers.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
