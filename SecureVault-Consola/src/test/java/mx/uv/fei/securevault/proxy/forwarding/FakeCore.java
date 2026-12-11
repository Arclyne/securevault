package mx.uv.fei.securevault.proxy.forwarding;


import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import mx.uv.fei.securevault.proxy.testing.TestKeystore;


final class FakeCore implements AutoCloseable {

    private static final String LOOPBACK = "127.0.0.1";
    private static final String CONTEXT_PROTOCOL = "TLS";
    private static final long JOIN_MILLIS = 5000L;
    private static final long TRICKLE_PAUSE_MILLIS = 100L;
    private static final int TRICKLE_BYTE = 'x';

    private final SSLServerSocket serverSocket;
    private final Behavior behavior;
    private final String response;
    private final AtomicReference<String> receivedLine = new AtomicReference<>();
    private final AtomicReference<String> protocol = new AtomicReference<>();
    private final AtomicReference<String> cipherSuite = new AtomicReference<>();
    private final Thread worker;

    private FakeCore(SSLServerSocket serverSocket, Behavior behavior, String response) {
        this.serverSocket = serverSocket;
        this.behavior = behavior;
        this.response = response;
        this.worker = new Thread(this::serveOnce);
        this.worker.setDaemon(true);
    }

    static FakeCore answering(Path keystorePath, String response) throws IOException, GeneralSecurityException {
        return start(keystorePath, Behavior.ANSWER, response);
    }

    static FakeCore silent(Path keystorePath) throws IOException, GeneralSecurityException {
        return start(keystorePath, Behavior.SILENT, "");
    }

    static FakeCore trickling(Path keystorePath) throws IOException, GeneralSecurityException {
        return start(keystorePath, Behavior.TRICKLE, "");
    }

    private static FakeCore start(Path keystorePath, Behavior behavior, String response)
            throws IOException, GeneralSecurityException {
        KeyStore keyStore = TestKeystore.read(keystorePath);
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, TestKeystore.PASSWORD.toCharArray());
        SSLContext context = SSLContext.getInstance(CONTEXT_PROTOCOL);
        context.init(keyManagerFactory.getKeyManagers(), null, null);
        SSLServerSocket serverSocket = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getByName(LOOPBACK));
        FakeCore fakeCore = new FakeCore(serverSocket, behavior, response);
        fakeCore.worker.start();

        return fakeCore;
    }

    int port() {
        return serverSocket.getLocalPort();
    }

    String receivedLine() throws InterruptedException {
        worker.join(JOIN_MILLIS);

        return receivedLine.get();
    }

    String negotiatedProtocol() throws InterruptedException {
        worker.join(JOIN_MILLIS);

        return protocol.get();
    }

    String negotiatedCipherSuite() throws InterruptedException {
        worker.join(JOIN_MILLIS);

        return cipherSuite.get();
    }

    private void serveOnce() {
        try (SSLSocket socket = (SSLSocket) serverSocket.accept()) {
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            receivedLine.set(reader.readLine());
            protocol.set(socket.getSession().getProtocol());
            cipherSuite.set(socket.getSession().getCipherSuite());
            respond(socket, reader);
        } catch (IOException | InterruptedException e) {
            receivedLine.compareAndSet(null, e.getClass().getSimpleName());
        }
    }

    private void respond(SSLSocket socket, BufferedReader reader) throws IOException, InterruptedException {
        OutputStream output = socket.getOutputStream();
        if (behavior == Behavior.ANSWER) {
            output.write((response + FrameFormat.LINE_END).getBytes(StandardCharsets.UTF_8));
            output.flush();
        } else if (behavior == Behavior.TRICKLE) {
            trickle(output);
        } else {
            reader.read();
        }
    }

    private void trickle(OutputStream output) throws IOException, InterruptedException {
        while (!serverSocket.isClosed()) {
            output.write(TRICKLE_BYTE);
            output.flush();
            Thread.sleep(TRICKLE_PAUSE_MILLIS);
        }
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }

    private enum Behavior {
        ANSWER,
        SILENT,
        TRICKLE
    }
}
