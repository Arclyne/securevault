package mx.uv.fei.securevault.proxy.listener;


import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.concurrent.ScheduledFuture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


final class ClientConnectionHandler implements Runnable {

    private static final Logger log = LoggerFactory.getLogger(ClientConnectionHandler.class);
    private static final String LINE_END = "\n";
    private static final String TIMEOUT_LOG = "Time limit reached, connection closed: {}";
    private static final String CONNECTION_ERROR_LOG = "Connection from {} ended with an error: {}";
    private static final String REJECTED_LOG = "Request from {} rejected: {}";
    private static final String RATE_LIMITED_LOG = "Request from {} exceeded the rate limit";

    private final Socket socket;
    private final String clientIp;
    private final ClientRequestHandler requestHandler;
    private final ConnectionLimits limits;

    ClientConnectionHandler(Socket socket, String clientIp, ClientRequestHandler requestHandler,
                            ConnectionLimits limits) {
        this.socket = socket;
        this.clientIp = clientIp;
        this.requestHandler = requestHandler;
        this.limits = limits;
    }

    @Override
    public void run() {
        try (Socket clientSocket = socket) {
            serveAndRelease(clientSocket);
        } catch (SocketTimeoutException e) {
            log.info(TIMEOUT_LOG, clientIp);
        } catch (IOException e) {
            log.warn(CONNECTION_ERROR_LOG, clientIp, e.getMessage());
        }
    }

    private void serveAndRelease(Socket clientSocket) throws IOException {
        try {
            serveRequests(clientSocket);
        } finally {
            limits.getConnectionLimiter().close(clientIp);
        }
    }

    private void serveRequests(Socket clientSocket) throws IOException {
        DeadlineInputStream input = new DeadlineInputStream(clientSocket, limits.getRequestTimeoutMillis());
        LargeLinePermit largeLinePermit = limits.getLargeLineGate().newPermit(clientIp);
        ClientLineReader reader = new ClientLineReader(new BufferedInputStream(input), limits.getMaxLineBytes(),
                largeLinePermit);
        OutputStream output = clientSocket.getOutputStream();
        try {
            boolean connectionKept = true;
            while (connectionKept) {
                input.startRequest();
                try {
                    connectionKept = answerNextRequest(reader, output);
                } finally {
                    largeLinePermit.release();
                }
            }
        } catch (LineTooLongException e) {
            reject(output, ListenerRejection.LINE_TOO_LONG, e);
        } catch (LargeLineBusyException e) {
            reject(output, ListenerRejection.BUSY, e);
        } catch (InvalidLineException e) {
            reject(output, ListenerRejection.INVALID_LINE, e);
        }
    }

    private boolean answerNextRequest(ClientLineReader reader, OutputStream output) throws IOException {
        Optional<String> requestLine = reader.readLine();
        boolean connectionKept = false;
        if (requestLine.isPresent()) {
            HandlerReply reply = replyTo(requestLine.get());
            writeLine(output, reply.getLine());
            connectionKept = !reply.isCloseAfter();
        }

        return connectionKept;
    }

    private HandlerReply replyTo(String requestLine) {
        HandlerReply reply;
        if (limits.getRateLimiter().tryAcquire(clientIp)) {
            reply = requestHandler.handle(requestLine, clientIp);
        } else {
            log.warn(RATE_LIMITED_LOG, clientIp);
            reply = HandlerReply.closeAfter(requestHandler.reject(ListenerRejection.RATE_LIMITED));
        }

        return reply;
    }

    private void reject(OutputStream output, ListenerRejection rejection, IOException cause) throws IOException {
        limits.getRateLimiter().tryAcquire(clientIp);
        log.warn(REJECTED_LOG, clientIp, cause.getMessage());
        writeLine(output, requestHandler.reject(rejection));
    }

    private void writeLine(OutputStream output, String line) throws IOException {
        ScheduledFuture<?> deadline = limits.getWriteDeadline().guard(socket);
        try {
            output.write((line + LINE_END).getBytes(StandardCharsets.UTF_8));
            output.flush();
        } finally {
            deadline.cancel(false);
        }
    }
}
