package mx.uv.fei.securevault.proxy;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.time.Clock;

import com.google.gson.JsonParser;
import mx.uv.fei.securevault.channel.AesGcmCipher;
import mx.uv.fei.securevault.channel.ChannelException;
import mx.uv.fei.securevault.channel.RequestSealer;
import mx.uv.fei.securevault.channel.ResponseOpener;
import mx.uv.fei.securevault.channel.SealedRequest;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


class LiveProxyPingTest {

    private static final Logger log = LoggerFactory.getLogger(LiveProxyPingTest.class);
    private static final String HOST_VARIABLE = "SV_LIVE_PROXY_HOST";
    private static final String PORT_VARIABLE = "SV_LIVE_PROXY_PORT";
    private static final String CERT_VARIABLE = "SV_LIVE_PROXY_CERT";
    private static final String MISSING_SETUP = "Live proxy variables are not set";
    private static final String CERTIFICATE_TYPE = "X.509";
    private static final String PING_BODY = "{\"action\":\"PING\"}";
    private static final String RESPONSE_LOG = "Core answered through the proxy: {}";
    private static final String DATA_FIELD = "data";
    private static final String MESSAGE_FIELD = "message";
    private static final String PONG = "PONG";
    private static final String LINE_END = "\n";
    private static final int TIMEOUT_MILLIS = 15000;

    @Test
    void ping_ThroughRunningProxy_ReturnsPongFromCore()
            throws IOException, GeneralSecurityException, ChannelException {
        String host = System.getenv(HOST_VARIABLE);
        String port = System.getenv(PORT_VARIABLE);
        String certificate = System.getenv(CERT_VARIABLE);
        assumeTrue(host != null && port != null && certificate != null, MISSING_SETUP);
        AesGcmCipher cipher = new AesGcmCipher(new SecureRandom());
        SealedRequest request = new RequestSealer(loadKey(certificate), cipher, Clock.systemUTC()).seal(PING_BODY);

        String response = new ResponseOpener(cipher)
                .open(exchange(host, Integer.parseInt(port), request.getLine()), request.getMessageKey());
        log.info(RESPONSE_LOG, response);

        assertEquals(PONG, JsonParser.parseString(response).getAsJsonObject()
                .getAsJsonObject(DATA_FIELD).get(MESSAGE_FIELD).getAsString());
    }

    private static PublicKey loadKey(String certificate) throws IOException, GeneralSecurityException {
        try (InputStream input = Files.newInputStream(Paths.get(certificate))) {
            return CertificateFactory.getInstance(CERTIFICATE_TYPE).generateCertificate(input).getPublicKey();
        }
    }

    private static String exchange(String host, int port, String line) throws IOException {
        try (Socket socket = new Socket(host, port)) {
            socket.setSoTimeout(TIMEOUT_MILLIS);
            OutputStream output = socket.getOutputStream();
            output.write((line + LINE_END).getBytes(StandardCharsets.UTF_8));
            output.flush();

            return new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                    .readLine();
        }
    }
}
