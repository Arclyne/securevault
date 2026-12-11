package mx.uv.fei.securevault.proxy.listener;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import mx.uv.fei.securevault.proxy.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


@Timeout(value = ClientListenerTest.TEST_TIMEOUT_SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ClientListenerTest {

    static final long TEST_TIMEOUT_SECONDS = 15L;
    private static final String LOOPBACK = "127.0.0.1";
    private static final int ANY_PORT = 0;
    private static final int THREADS = 4;
    private static final int CONNECTIONS_PER_IP = 2;
    private static final int REQUESTS_PER_SECOND = 1;
    private static final int BURST = 2;
    private static final int MAX_LINE_BYTES = 64;
    private static final int LARGE_REQUESTS = 1;
    private static final int TIMEOUT_MILLIS = 8000;
    private static final int SHORT_TIMEOUT_MILLIS = 300;
    private static final int READ_TIMEOUT_MILLIS = 2000;
    private static final String REQUEST = "hello";
    private static final String SECOND_REQUEST = "again";
    private static final byte INVALID_UTF8_BYTE = (byte) 0xC3;
    private static final byte LETTER = 'a';
    private static final String LINE_END = "\n";
    private static final long START_SECONDS = 1_800_000_000L;
    private static final int LARGE_MAX_LINE_BYTES = ClientLineReader.LARGE_LINE_THRESHOLD_BYTES * 2;
    private static final int LARGE_LINE_EXTRA_BYTES = 10;
    private static final long HOLD_PERMIT_MILLIS = 300L;
    private static final long TRICKLE_INTERVAL_MILLIS = 100L;
    private static final int TRICKLE_BYTES = 20;
    private static final long CLOSE_EXPECTED_BEFORE_MILLIS = 1500L;
    private static final int END_OF_STREAM = -1;
    private static final long NANOS_PER_MILLI = 1_000_000L;
    private static final Logger log = LoggerFactory.getLogger(ClientListenerTest.class);
    private static final String TRICKLE_STOPPED_LOG = "Trickle stopped: {}";
    private static final String CONNECTION_RESET_LOG = "Connection ended with an error: {}";

    private ClientListener listener;

    @AfterEach
    void tearDown() {
        if (listener != null) {
            listener.stop();
        }
    }

    @Test
    void serve_OneRequest_RepliesWithClientIp() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            send(socket, REQUEST);

            String reply = reader(socket).readLine();

            assertEquals(expectedReply(REQUEST), reply);
        }
    }

    @Test
    void serve_TwoRequestsOnOneConnection_AnswersSecond() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            BufferedReader reader = reader(socket);
            send(socket, REQUEST);
            reader.readLine();
            send(socket, SECOND_REQUEST);

            String reply = reader.readLine();

            assertEquals(expectedReply(SECOND_REQUEST), reply);
        }
    }

    @Test
    void serve_HandlerAsksToClose_ClosesConnection() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            BufferedReader reader = reader(socket);
            send(socket, StubRequestHandler.CLOSE_REQUEST);
            reader.readLine();

            String afterClose = reader.readLine();

            assertNull(afterClose);
        }
    }

    @Test
    void serve_BurstExceeded_RepliesRateLimited() throws IOException {
        start(config(1, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            BufferedReader reader = reader(socket);
            send(socket, REQUEST);
            reader.readLine();
            send(socket, SECOND_REQUEST);

            String reply = reader.readLine();

            assertEquals(rejected(ListenerRejection.RATE_LIMITED), reply);
        }
    }

    @Test
    void serve_BurstExceeded_ClosesConnection() throws IOException {
        start(config(1, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            BufferedReader reader = reader(socket);
            send(socket, REQUEST);
            reader.readLine();
            send(socket, SECOND_REQUEST);
            reader.readLine();

            String afterRejection = reader.readLine();

            assertNull(afterRejection);
        }
    }

    @Test
    void serve_LineAboveLimit_RepliesLineTooLong() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            send(socket, longText());

            String reply = reader(socket).readLine();

            assertEquals(rejected(ListenerRejection.LINE_TOO_LONG), reply);
        }
    }

    @Test
    void serve_InvalidUtf8_RepliesInvalidLine() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            OutputStream output = socket.getOutputStream();
            output.write(new byte[]{INVALID_UTF8_BYTE, '\n'});
            output.flush();

            String reply = reader(socket).readLine();

            assertEquals(rejected(ListenerRejection.INVALID_LINE), reply);
        }
    }

    @Test
    void serve_TooManyConnectionsFromOneIp_ClosesExtraConnection() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket first = connect(); Socket second = connect(); Socket third = connect()) {
            send(first, REQUEST);
            reader(first).readLine();
            send(second, REQUEST);
            reader(second).readLine();

            String reply = reader(third).readLine();

            assertNull(reply);
        }
    }

    @Test
    void serve_ConnectionClosed_FreesSlotForSameIp() throws IOException {
        start(config(BURST, TIMEOUT_MILLIS));
        try (Socket first = connect()) {
            BufferedReader firstReader = reader(first);
            send(first, StubRequestHandler.CLOSE_REQUEST);
            firstReader.readLine();
            firstReader.readLine();
        }
        try (Socket second = connect(); Socket third = connect()) {
            send(third, REQUEST);

            String reply = reader(third).readLine();

            assertEquals(expectedReply(REQUEST), reply);
        }
    }

    @Test
    void serve_ClientSilent_ClosesAfterTimeout() throws IOException {
        start(config(BURST, SHORT_TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            String reply = reader(socket).readLine();

            assertNull(reply);
        }
    }

    @Test
    void serve_TrickleSlowerThanDeadline_ClosesAtDeadline() throws IOException {
        start(config(BURST, SHORT_TIMEOUT_MILLIS));
        try (Socket socket = connect()) {
            startTrickle(socket);

            long elapsedMillis = millisUntilClosed(socket);

            assertTrue(elapsedMillis < CLOSE_EXPECTED_BEFORE_MILLIS);
        }
    }

    @Test
    void serve_RejectedLineSpendsToken_NextRequestRateLimited() throws IOException {
        start(config(1, TIMEOUT_MILLIS));
        try (Socket first = connect()) {
            OutputStream output = first.getOutputStream();
            output.write(new byte[]{INVALID_UTF8_BYTE, '\n'});
            output.flush();
            reader(first).readLine();
        }
        try (Socket second = connect()) {
            send(second, REQUEST);

            String reply = reader(second).readLine();

            assertEquals(rejected(ListenerRejection.RATE_LIMITED), reply);
        }
    }

    @Test
    void serve_SameIpSendsTwoLargeLines_RepliesBusy() throws IOException, InterruptedException {
        start(largeLineConfig());
        try (Socket first = connect(); Socket second = connect()) {
            first.getOutputStream().write(largeBytes());
            first.getOutputStream().flush();
            Thread.sleep(HOLD_PERMIT_MILLIS);
            second.getOutputStream().write(largeBytes());
            send(second, "");

            String reply = reader(second).readLine();

            assertEquals(rejected(ListenerRejection.BUSY), reply);
        }
    }

    private void start(ListenerConfig config) throws IOException {
        listener = ClientListener.open(config, new StubRequestHandler(), new MutableClock(START_SECONDS));
        Thread serveThread = new Thread(listener::serve);
        serveThread.setDaemon(true);
        serveThread.start();
    }

    private static ListenerConfig config(int burst, int timeoutMillis) {
        return new ListenerConfig(LOOPBACK, ANY_PORT, THREADS, CONNECTIONS_PER_IP, REQUESTS_PER_SECOND, burst,
                MAX_LINE_BYTES, LARGE_REQUESTS, timeoutMillis);
    }

    private static ListenerConfig largeLineConfig() {
        return new ListenerConfig(LOOPBACK, ANY_PORT, THREADS, CONNECTIONS_PER_IP, REQUESTS_PER_SECOND, BURST,
                LARGE_MAX_LINE_BYTES, LARGE_REQUESTS + 1, TIMEOUT_MILLIS);
    }

    private static byte[] largeBytes() {
        byte[] bytes = new byte[ClientLineReader.LARGE_LINE_THRESHOLD_BYTES + LARGE_LINE_EXTRA_BYTES];
        Arrays.fill(bytes, LETTER);

        return bytes;
    }

    private static void startTrickle(Socket socket) {
        Thread trickle = new Thread(() -> trickle(socket));
        trickle.setDaemon(true);
        trickle.start();
    }

    private static void trickle(Socket socket) {
        try {
            OutputStream output = socket.getOutputStream();
            for (int index = 0; index < TRICKLE_BYTES; index++) {
                output.write(LETTER);
                output.flush();
                Thread.sleep(TRICKLE_INTERVAL_MILLIS);
            }
        } catch (IOException e) {
            log.debug(TRICKLE_STOPPED_LOG, e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static long millisUntilClosed(Socket socket) {
        long startNanos = System.nanoTime();
        try {
            int read = socket.getInputStream().read();
            while (read != END_OF_STREAM) {
                read = socket.getInputStream().read();
            }
        } catch (IOException e) {
            log.debug(CONNECTION_RESET_LOG, e.getMessage());
        }

        return (System.nanoTime() - startNanos) / NANOS_PER_MILLI;
    }

    private Socket connect() throws IOException {
        Socket socket = new Socket(LOOPBACK, listener.getLocalPort());
        socket.setSoTimeout(READ_TIMEOUT_MILLIS);

        return socket;
    }

    private static void send(Socket socket, String line) throws IOException {
        OutputStream output = socket.getOutputStream();
        output.write((line + LINE_END).getBytes(StandardCharsets.UTF_8));
        output.flush();
    }

    private static BufferedReader reader(Socket socket) throws IOException {
        return new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
    }

    private static String expectedReply(String line) {
        return StubRequestHandler.REPLY_PREFIX + LOOPBACK + StubRequestHandler.SEPARATOR + line;
    }

    private static String rejected(ListenerRejection rejection) {
        return StubRequestHandler.REJECTED_PREFIX + rejection.name();
    }

    private static String longText() {
        char[] characters = new char[MAX_LINE_BYTES + 1];
        Arrays.fill(characters, (char) LETTER);

        return new String(characters);
    }
}
