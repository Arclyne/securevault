package mx.uv.fei.securevault.proxy.forwarding;


import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;


final class FakeCore implements AutoCloseable {

    private static final String LOOPBACK = "127.0.0.1";
    private static final long JOIN_MILLIS = 5000L;

    private final SSLServerSocket serverSocket;
    private final Optional<String> response;
    private final AtomicReference<String> receivedLine = new AtomicReference<>();
    private final AtomicReference<String> protocol = new AtomicReference<>();
    private final Thread worker;

    private FakeCore(SSLServerSocket serverSocket, Optional<String> response) {
        this.serverSocket = serverSocket;
        this.response = response;
        this.worker = new Thread(this::serveOnce);
        this.worker.setDaemon(true);
    }

    static FakeCore answering(Path keystorePath, String response) throws IOException, GeneralSecurityException {
        return start(keystorePath, Optional.of(response));
    }

    static FakeCore silent(Path keystorePath) throws IOException, GeneralSecurityException {
        return start(keystorePath, Optional.empty());
    }

    private static FakeCore start(Path keystorePath, Optional<String> response)
            throws IOException, GeneralSecurityException {
        KeyStore keyStore = KeyStore.getInstance(TestKeystore.TYPE);
        try (InputStream input = Files.newInputStream(keystorePath)) {
            keyStore.load(input, TestKeystore.PASSWORD.toCharArray());
        }
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, TestKeystore.PASSWORD.toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagerFactory.getKeyManagers(), null, null);
        SSLServerSocket serverSocket = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getByName(LOOPBACK));
        FakeCore fakeCore = new FakeCore(serverSocket, response);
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

    private void serveOnce() {
        try (SSLSocket socket = (SSLSocket) serverSocket.accept()) {
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            receivedLine.set(reader.readLine());
            protocol.set(socket.getSession().getProtocol());
            if (response.isPresent()) {
                OutputStream output = socket.getOutputStream();
                output.write((response.get() + "\n").getBytes(StandardCharsets.UTF_8));
                output.flush();
            } else {
                reader.read();
            }
        } catch (IOException e) {
            receivedLine.compareAndSet(null, e.getClass().getSimpleName());
        }
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }
}
