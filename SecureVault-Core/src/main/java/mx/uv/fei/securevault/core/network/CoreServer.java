package mx.uv.fei.securevault.core.network;


import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.protocol.ProxyAuthenticator;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import mx.uv.fei.securevault.core.protocol.TraceIdGenerator;
import mx.uv.fei.securevault.core.security.MessageAuthenticator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class CoreServer {

    private static final Logger log = LoggerFactory.getLogger(CoreServer.class);
    private static final long IDLE_THREAD_SECONDS = 0L;
    private static final long SHUTDOWN_WAIT_SECONDS = 5L;
    private static final long ACCEPT_RETRY_DELAY_MILLIS = 200L;

    private final SSLServerSocket serverSocket;
    private final ThreadPoolExecutor workers;
    private final RequestHandler requestHandler;
    private final int maxLineBytes;
    private final int requestTimeoutMillis;
    private final int connectionLifetimeMillis;

    private CoreServer(SSLServerSocket serverSocket, AppConfig config) {
        this.serverSocket = serverSocket;
        this.workers = new ThreadPoolExecutor(config.getThreadCount(), config.getThreadCount(),
                IDLE_THREAD_SECONDS, TimeUnit.SECONDS, new ArrayBlockingQueue<>(config.getThreadCount()));
        this.requestHandler = new RequestHandler(
                new ProxyAuthenticator(config.getProxyAccessKeyId(), new MessageAuthenticator(config.getProxyKey())),
                new TraceIdGenerator());
        this.maxLineBytes = config.getMaxLineBytes();
        this.requestTimeoutMillis = config.getRequestTimeoutMillis();
        this.connectionLifetimeMillis = config.getConnectionLifetimeMillis();
    }

    public static CoreServer open(AppConfig config) throws TlsSetupException {
        SSLServerSocket serverSocket = TlsServerSocketFactory.create(config);

        return new CoreServer(serverSocket, config);
    }

    public int getLocalPort() {
        return serverSocket.getLocalPort();
    }

    public void serve() {
        log.info("Servidor TLS escuchando en {}:{}", serverSocket.getInetAddress().getHostAddress(), getLocalPort());
        while (!serverSocket.isClosed() && !Thread.currentThread().isInterrupted()) {
            acceptNextClient();
        }
    }

    public void stop() {
        try {
            serverSocket.close();
        } catch (IOException e) {
            log.warn("Error al cerrar el puerto del servidor: {}", e.getMessage());
        }
        workers.shutdown();
        awaitWorkers();
        log.info("Servidor detenido");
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
            log.warn("No se pudo aceptar una conexión: {}", failure.getMessage());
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
            workers.execute(new ClientConnectionHandler(clientSocket, requestHandler, maxLineBytes,
                    requestTimeoutMillis, connectionLifetimeMillis));
        } catch (RejectedExecutionException e) {
            log.warn("Servidor saturado, se rechaza la conexión de {}", clientSocket.getRemoteSocketAddress());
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
