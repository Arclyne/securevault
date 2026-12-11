package mx.uv.fei.securevault.client.network;

import java.io.IOException;
import java.security.GeneralSecurityException;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.channel.ChannelException;


public final class CoreConnection {

    private static final String UNREACHABLE_MESSAGE = "No se pudo comunicar con el servidor: %s";

    private final ProxyClient proxyClient;

    public CoreConnection(ProxyClient proxyClient) {
        this.proxyClient = proxyClient;
    }

    public JsonObject call(JsonObject request) throws ServerCallException {
        String response;
        try {
            response = proxyClient.send(request.toString());
        } catch (IOException | GeneralSecurityException | ChannelException e) {
            throw new ServerCallException(String.format(UNREACHABLE_MESSAGE, e.getMessage()), e);
        }

        return ServerResponse.dataOf(response);
    }
}
