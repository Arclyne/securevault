package mx.uv.fei.securevault.core.network;


import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.config.LineLimits;
import mx.uv.fei.securevault.core.protocol.AuditTrail;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import mx.uv.fei.securevault.core.protocol.RequestHandlerFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class CoreServer {

    private static final Logger log = LoggerFactory.getLogger(CoreServer.class);
    private static final long IDLE_THREAD_SECONDS = 0L;
    private static final long SHUTDOWN_WAIT_SECONDS = 5L;
    private static final long ACCEPT_RETRY_DELAY_MILLIS = 200L;
    private static final String LISTENING_LOG = "TLS server listening on {}:{}";
    private static final String CLOSE_ERROR_LOG = "Error while closing the server port: {}";
    private static final String STOPPED_LOG = "Server stopped";
    private static final String ACCEPT_ERROR_LOG = "Could not accept a connection: {}";
    private static final String SATURATED_LOG = "Server saturated, rejecting connection from {}";

    private final SSLServerSocket serverSocket;
    private final ThreadPoolExecutor workers;
    private final RequestHandler requestHandler;
    private final LineLimits lineLimits;
    private final LargeLineGate largeLineGate;
    private final int requestTimeoutMillis;
    private final int connectionLifetimeMillis;

    private CoreServer(SSLServerSocket serverSocket, AppConfig config, AuditTrail auditTrail) {
        this.serverSocket = serverSocket;
        this.workers = new ThreadPoolExecutor(config.getThreadCount(), config.getThreadCount(),
                IDLE_THREAD_SECONDS, TimeUnit.SECONDS, new ArrayBlockingQueue<>(config.getThreadCount()));
        this.requestHandler = RequestHandlerFactory.create(config, Clock.systemUTC(), auditTrail);
        this.lineLimits = config.getLineLimits();
        this.largeLineGate = new LargeLineGate(config.getMaxLargeRequests(), LargeLineGate.DEFAULT_WAIT_MILLIS);
        this.requestTimeoutMillis = config.getRequestTimeoutMillis();
        this.connectionLifetimeMillis = config.getConnectionLifetimeMillis();
    }

    public static CoreServer open(AppConfig config, AuditTrail auditTrail)
            throws IOException, GeneralSecurityException {
        SSLServerSocket serverSocket = TlsServerSocketFactory.create(config);

        return new CoreServer(serverSocket, config, auditTrail);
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
        log.info(STOPPED_LOG);
    }

    private void acceptNextClient() {
        try {
            dispatch(serverSocket.accept());
        } catch (IOException e) {
            reportAcceptFailure(e);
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

    private void dispatch(Socket clientSocket) throws IOException {
        try {
            workers.execute(new ClientConnectionHandler(clientSocket, requestHandler, lineLimits, largeLineGate,
                    requestTimeoutMillis, connectionLifetimeMillis));
        } catch (RejectedExecutionException e) {
            log.warn(SATURATED_LOG, clientSocket.getRemoteSocketAddress());
            clientSocket.close();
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
