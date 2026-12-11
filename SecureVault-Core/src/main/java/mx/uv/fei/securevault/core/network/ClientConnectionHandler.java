package mx.uv.fei.securevault.core.network;


import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import mx.uv.fei.securevault.core.config.LineLimits;
import mx.uv.fei.securevault.core.protocol.RequestHandler;
import mx.uv.fei.securevault.core.protocol.RequestOutcome;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class ClientConnectionHandler implements Runnable {

    private static final Logger log = LoggerFactory.getLogger(ClientConnectionHandler.class);
    private static final String LINE_END = "\n";
    private static final String TIMEOUT_LOG = "Time limit reached, connection closed: {}";
    private static final String CONNECTION_ERROR_LOG = "Connection from {} ended with an error: {}";
    private static final String UNEXPECTED_ERROR_LOG = "Unexpected error while serving {}";

    private final Socket socket;
    private final RequestHandler requestHandler;
    private final LineLimits lineLimits;
    private final LargeLineGate largeLineGate;
    private final int requestTimeoutMillis;
    private final int connectionLifetimeMillis;

    public ClientConnectionHandler(Socket socket, RequestHandler requestHandler, LineLimits lineLimits,
                                   LargeLineGate largeLineGate, int requestTimeoutMillis,
                                   int connectionLifetimeMillis) {
        this.socket = socket;
        this.requestHandler = requestHandler;
        this.lineLimits = lineLimits;
        this.largeLineGate = largeLineGate;
        this.requestTimeoutMillis = requestTimeoutMillis;
        this.connectionLifetimeMillis = connectionLifetimeMillis;
    }

    @Override
    public void run() {
        String remoteAddress = String.valueOf(socket.getRemoteSocketAddress());
        try (Socket clientSocket = socket) {
            serveRequests(clientSocket, clientSocket.getInetAddress().getHostAddress());
        } catch (SocketTimeoutException e) {
            log.info(TIMEOUT_LOG, remoteAddress);
        } catch (IOException e) {
            log.warn(CONNECTION_ERROR_LOG, remoteAddress, e.getMessage());
        } catch (RuntimeException e) {
            log.error(UNEXPECTED_ERROR_LOG, remoteAddress, e);
        }
    }

    private void serveRequests(Socket clientSocket, String sourceIp) throws IOException {
        DeadlineInputStream input = new DeadlineInputStream(clientSocket, requestTimeoutMillis,
                connectionLifetimeMillis);
        LargeLinePermit largeLinePermit = largeLineGate.newPermit();
        LineReader reader = new LineReader(new BufferedInputStream(input), lineLimits, largeLinePermit);
        OutputStream output = clientSocket.getOutputStream();
        try {
            boolean connectionKept = true;
            while (connectionKept) {
                input.startRequest();
                try {
                    connectionKept = answerNextRequest(reader, output, sourceIp);
                } finally {
                    largeLinePermit.release();
                }
            }
        } catch (LargeLineBusyException e) {
            writeLine(output, requestHandler.rejectBusyFrame(e.getMessage(), sourceIp).getResponseLine());
        } catch (InvalidFrameException e) {
            writeLine(output, requestHandler.rejectInvalidFrame(e.getMessage(), sourceIp).getResponseLine());
        }
    }

    private boolean answerNextRequest(LineReader reader, OutputStream output, String sourceIp)
            throws IOException {
        Optional<String> requestLine = reader.readLine();
        boolean connectionKept = false;
        if (requestLine.isPresent()) {
            RequestOutcome outcome = requestHandler.handle(requestLine.get(), sourceIp);
            writeLine(output, outcome.getResponseLine());
            connectionKept = outcome.isConnectionKept();
        }

        return connectionKept;
    }

    private void writeLine(OutputStream output, String line) throws IOException {
        output.write((line + LINE_END).getBytes(StandardCharsets.UTF_8));
        output.flush();
    }
}
