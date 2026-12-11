package mx.uv.fei.securevault.core.network;


import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

import mx.uv.fei.securevault.core.config.ConnectionLimits;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class ClientConnectionHandler implements Runnable {

    private static final Logger log = LoggerFactory.getLogger(ClientConnectionHandler.class);
    private static final String LINE_END = "\n";

    private final Socket socket;
    private final ConnectionLimits limits;
    private final RequestHandler requestHandler;

    public ClientConnectionHandler(Socket socket, ConnectionLimits limits, RequestHandler requestHandler) {
        this.socket = socket;
        this.limits = limits;
        this.requestHandler = requestHandler;
    }

    @Override
    public void run() {
        String remoteAddress = socket.getRemoteSocketAddress().toString();
        try (Socket clientSocket = socket) {
            clientSocket.setSoTimeout(limits.getReadTimeoutMillis());
            serveRequests(clientSocket);
        } catch (FrameTooLargeException e) {
            log.warn("Trama demasiado grande desde {}", remoteAddress);
        } catch (SocketTimeoutException e) {
            log.info("Conexión inactiva cerrada: {}", remoteAddress);
        } catch (IOException e) {
            log.warn("Conexión terminada con error desde {}: {}", remoteAddress, e.getMessage());
        }
    }

    private void serveRequests(Socket clientSocket) throws IOException {
        LineReader reader = new LineReader(clientSocket.getInputStream(), limits.getMaxLineBytes());
        OutputStream output = clientSocket.getOutputStream();
        try {
            String requestLine = reader.readLine();
            while (requestLine != null) {
                writeLine(output, requestHandler.handle(requestLine));
                requestLine = reader.readLine();
            }
        } catch (FrameTooLargeException e) {
            writeLine(output, requestHandler.buildErrorResponse());
            throw e;
        }
    }

    private void writeLine(OutputStream output, String line) throws IOException {
        output.write((line + LINE_END).getBytes(StandardCharsets.UTF_8));
        output.flush();
    }
}
