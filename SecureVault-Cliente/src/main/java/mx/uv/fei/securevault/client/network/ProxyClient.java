
package mx.uv.fei.securevault.client.network;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;

import javax.crypto.SecretKey;

import mx.uv.fei.securevault.channel.AesGcmCipher;
import mx.uv.fei.securevault.channel.ChannelException;
import mx.uv.fei.securevault.channel.RequestSealer;
import mx.uv.fei.securevault.channel.ResponseOpener;
import mx.uv.fei.securevault.channel.SealedRequest;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonParseException;

public final class ProxyClient {

    private static final int CONNECT_TIMEOUT = 5000;
    private static final int READ_TIMEOUT = 15000;

    private final String host;
    private final int port;
    private final RequestSealer requestSealer;
    private final ResponseOpener responseOpener;

    public ProxyClient(String host, int port, PublicKey proxyPublicKey) {
        this.host = host;
        this.port = port;

        AesGcmCipher cipher = new AesGcmCipher(new SecureRandom());

        this.requestSealer = new RequestSealer(
                proxyPublicKey, cipher, Clock.systemUTC());

        this.responseOpener = new ResponseOpener(cipher);
    }

    public String send(String jsonRequest)
            throws IOException, GeneralSecurityException, ChannelException {

        SealedRequest sealedRequest = requestSealer.seal(jsonRequest);

        try (Socket socket = new Socket()) {

            socket.connect(
                    new InetSocketAddress(host, port),
                    CONNECT_TIMEOUT);

            socket.setSoTimeout(READ_TIMEOUT);

            try (BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(
                            socket.getOutputStream(),
                            StandardCharsets.UTF_8));
                 BufferedReader reader = new BufferedReader(
                         new InputStreamReader(
                                 socket.getInputStream(),
                                 StandardCharsets.UTF_8))) {

                writer.write(sealedRequest.getLine());
                writer.newLine();
                writer.flush();

                String responseLine = reader.readLine();

                if (responseLine == null) {
                    throw new IOException(
                            "El Proxy cerró la conexión sin responder.");
                }

                String transportError = readTransportError(responseLine);

                if (transportError != null) {
                    throw new IOException(transportError);
                }

                SecretKey messageKey = sealedRequest.getMessageKey();

                return responseOpener.open(responseLine, messageKey);
            }
        }
    }

    private String readTransportError(String response) {
        try {
            JsonElement element = JsonParser.parseString(response);

            if (!element.isJsonObject()) {
                return null;
            }

            JsonObject json = element.getAsJsonObject();

            if (json.has("status")
                    && json.has("code")
                    && json.has("traceId")
                    && "ERROR".equals(json.get("status").getAsString())) {

                return "Error de transporte del Proxy. Código: "
                        + json.get("code").getAsString()
                        + ". Folio: "
                        + json.get("traceId").getAsString();
            }

        } catch (JsonParseException e) {
            return null;
        }

        return null;
    }
}
