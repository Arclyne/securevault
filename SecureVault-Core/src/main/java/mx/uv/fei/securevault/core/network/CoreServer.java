package mx.uv.fei.securevault.core.network;


import java.io.IOException;
import java.net.Socket;
import java.net.SocketException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class CoreServer {

    private static final Logger log = LoggerFactory.getLogger(CoreServer.class);
    private static final long IDLE_THREAD_SECONDS = 0L;
    private static final long SHUTDOWN_WAIT_SECONDS = 5L;

    private final SSLServerSocket serverSocket;
    private final ThreadPoolExecutor workers;
    private final RequestHandler requestHandler;
    private final int maxLineBytes;
    private final int readTimeoutMillis;

    private CoreServer(SSLServerSocket serverSocket, AppConfig config) {
        this.serverSocket = serverSocket;
        this.workers = new ThreadPoolExecutor(config.getThreadCount(), config.getThreadCount(),
                IDLE_THREAD_SECONDS, TimeUnit.SECONDS, new ArrayBlockingQueue<>(config.getThreadCount()));
        this.requestHandler = new RequestHandler();
        this.maxLineBytes = config.getMaxLineBytes();
        this.readTimeoutMillis = config.getReadTimeoutMillis();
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
        while (!serverSocket.isClosed()) {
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
            Socket clientSocket = serverSocket.accept();
            dispatch(clientSocket);
        } catch (SocketException e) {
            log.debug("Puerto del servidor cerrado: {}", e.getMessage());
        } catch (IOException e) {
            log.warn("No se pudo aceptar una conexión: {}", e.getMessage());
        }
    }

    private void dispatch(Socket clientSocket) throws IOException {
        try {
            workers.execute(new ClientConnectionHandler(clientSocket, requestHandler, maxLineBytes, readTimeoutMillis));
        } catch (RejectedExecutionException e) {
            log.warn("Servidor saturado, se rechaza la conexión de {}", clientSocket.getRemoteSocketAddress());
            clientSocket.close();
        }
    }

    private void awaitWorkers() {
        try {
            workers.awaitTermination(SHUTDOWN_WAIT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
