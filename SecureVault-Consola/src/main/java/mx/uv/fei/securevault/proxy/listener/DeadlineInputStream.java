package mx.uv.fei.securevault.proxy.listener;


import java.io.FilterInputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;


public final class DeadlineInputStream extends FilterInputStream {

    private static final String REQUEST_TIMEOUT_MESSAGE = "Request time limit exceeded";

    private final Socket socket;
    private final long requestTimeoutNanos;
    private long requestDeadlineNanos;

    public DeadlineInputStream(Socket socket, int requestTimeoutMillis) throws IOException {
        super(socket.getInputStream());
        this.socket = socket;
        this.requestTimeoutNanos = TimeUnit.MILLISECONDS.toNanos(requestTimeoutMillis);
        this.requestDeadlineNanos = System.nanoTime() + requestTimeoutNanos;
    }

    public void startRequest() {
        requestDeadlineNanos = System.nanoTime() + requestTimeoutNanos;
    }

    @Override
    public int read() throws IOException {
        applyRemainingTime();

        return super.read();
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        applyRemainingTime();

        return super.read(buffer, offset, length);
    }

    private void applyRemainingTime() throws IOException {
        long remainingMillis = TimeUnit.NANOSECONDS.toMillis(requestDeadlineNanos - System.nanoTime());
        if (remainingMillis < 1) {
            throw new SocketTimeoutException(REQUEST_TIMEOUT_MESSAGE);
        }
        socket.setSoTimeout((int) remainingMillis);
    }
}
