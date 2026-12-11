package mx.uv.fei.securevault.proxy;


import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKey;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import mx.uv.fei.securevault.proxy.forwarding.SignedEnvelopeFactory;
import mx.uv.fei.securevault.proxy.security.MessageSigner;
import mx.uv.fei.securevault.proxy.testing.TestKeystore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


final class VerifyingCore implements AutoCloseable {

    static final String ECHO_FIELD = "echo";
    static final String DATA_FIELD = "data";
    private static final Logger log = LoggerFactory.getLogger(VerifyingCore.class);
    private static final String LOOPBACK = "127.0.0.1";
    private static final int ANY_PORT = 0;
    private static final int BACKLOG = 4;
    private static final String CONTEXT_PROTOCOL = "TLS";
    private static final String LINE_END = "\n";
    private static final String STATUS_FIELD = "status";
    private static final String OK_STATUS = "OK";
    private static final String BAD_SIGNATURE_REPLY = "{\"status\":\"ERROR\",\"code\":100}";
    private static final String STOPPED_LOG = "Verifying core stopped: {}";

    private final SSLServerSocket serverSocket;
    private final MessageSigner signer;
    private final Thread worker;
    private final AtomicInteger receivedRequests = new AtomicInteger();

    private VerifyingCore(SSLServerSocket serverSocket, SecretKey proxyKey) {
        this.serverSocket = serverSocket;
        this.signer = new MessageSigner(proxyKey);
        this.worker = new Thread(this::serve);
        this.worker.setDaemon(true);
    }

    static VerifyingCore start(Path keystorePath, SecretKey proxyKey) throws IOException, GeneralSecurityException {
        KeyStore keyStore = TestKeystore.read(keystorePath);
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, TestKeystore.PASSWORD.toCharArray());
        SSLContext context = SSLContext.getInstance(CONTEXT_PROTOCOL);
        context.init(keyManagerFactory.getKeyManagers(), null, null);
        SSLServerSocket serverSocket = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(ANY_PORT, BACKLOG, InetAddress.getByName(LOOPBACK));
        VerifyingCore core = new VerifyingCore(serverSocket, proxyKey);
        core.worker.start();

        return core;
    }

    int receivedRequests() {
        return receivedRequests.get();
    }

    int port() {
        return serverSocket.getLocalPort();
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }

    private void serve() {
        try {
            while (!serverSocket.isClosed()) {
                answer((SSLSocket) serverSocket.accept());
            }
        } catch (IOException | GeneralSecurityException e) {
            log.debug(STOPPED_LOG, e.getMessage());
        }
    }

    private void answer(SSLSocket socket) throws IOException, GeneralSecurityException {
        try (SSLSocket connection = socket) {
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8));
            String reply = replyTo(JsonParser.parseString(reader.readLine()).getAsJsonObject());
            OutputStream output = connection.getOutputStream();
            output.write((reply + LINE_END).getBytes(StandardCharsets.UTF_8));
            output.flush();
        }
    }

    private String replyTo(JsonObject envelope) throws GeneralSecurityException {
        receivedRequests.incrementAndGet();
        String reply = BAD_SIGNATURE_REPLY;
        if (hasValidSignature(envelope)) {
            JsonObject data = new JsonObject();
            data.addProperty(ECHO_FIELD, envelope.get(SignedEnvelopeFactory.BODY_FIELD).getAsString());
            JsonObject response = new JsonObject();
            response.addProperty(STATUS_FIELD, OK_STATUS);
            response.add(DATA_FIELD, data);
            reply = response.toString();
        }

        return reply;
    }

    private boolean hasValidSignature(JsonObject envelope) throws GeneralSecurityException {
        String signedContent = String.join(SignedEnvelopeFactory.SIGNED_CONTENT_SEPARATOR,
                envelope.get(SignedEnvelopeFactory.KEY_ID_FIELD).getAsString(),
                envelope.get(SignedEnvelopeFactory.TIMESTAMP_FIELD).getAsString(),
                envelope.get(SignedEnvelopeFactory.NONCE_FIELD).getAsString(),
                envelope.get(SignedEnvelopeFactory.BODY_FIELD).getAsString());
        byte[] received = Base64.getDecoder().decode(envelope.get(SignedEnvelopeFactory.SIGNATURE_FIELD).getAsString());

        return MessageDigest.isEqual(signer.sign(signedContent), received);
    }
}
