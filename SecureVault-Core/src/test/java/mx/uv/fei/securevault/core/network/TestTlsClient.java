package mx.uv.fei.securevault.core.network;


import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;


final class TestTlsClient {

    static final String HOST = "127.0.0.1";
    private static final String CLIENT_PROTOCOL = "TLS";
    private static final String LINE_FEED = "\n";
    private static final int READ_TIMEOUT_MILLIS = 4000;
    private static final int END_OF_STREAM = -1;

    private TestTlsClient() {
    }

    static SSLSocket connect(Path keystorePath, int port) throws IOException, GeneralSecurityException {
        KeyStore trustStore = KeyStore.getInstance(TestKeystore.TYPE);
        try (InputStream input = Files.newInputStream(keystorePath)) {
            trustStore.load(input, TestKeystore.PASSWORD.toCharArray());
        }
        TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        SSLContext context = SSLContext.getInstance(CLIENT_PROTOCOL);
        context.init(null, trustManagerFactory.getTrustManagers(), null);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(HOST, port);
        socket.setSoTimeout(READ_TIMEOUT_MILLIS);

        return socket;
    }

    static void send(SSLSocket socket, String text) throws IOException {
        OutputStream output = socket.getOutputStream();
        output.write(text.getBytes(StandardCharsets.UTF_8));
        output.flush();
    }

    static String exchange(SSLSocket socket, String requestLine) throws IOException {
        send(socket, requestLine + LINE_FEED);
        BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));

        return reader.readLine();
    }

    static boolean isClosedByServer(SSLSocket socket) {
        boolean closed;
        try {
            closed = socket.getInputStream().read() == END_OF_STREAM;
        } catch (SocketTimeoutException e) {
            closed = false;
        } catch (IOException e) {
            closed = true;
        }

        return closed;
    }
}
