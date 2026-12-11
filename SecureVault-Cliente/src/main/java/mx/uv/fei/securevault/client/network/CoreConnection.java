package mx.uv.fei.securevault.client.network;

import java.io.IOException;
import java.security.GeneralSecurityException;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.channel.ChannelException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class CoreConnection implements RequestChannel {

    private static final Logger log = LoggerFactory.getLogger(CoreConnection.class);
    private static final String UNREACHABLE_MESSAGE = "No se pudo comunicar con el servidor. Intenta de nuevo.";
    private static final String UNREACHABLE_LOG = "The request could not reach the Core through the proxy";

    private final ProxyClient proxyClient;

    public CoreConnection(ProxyClient proxyClient) {
        this.proxyClient = proxyClient;
    }

    @Override
    public JsonObject call(JsonObject request) throws ServerCallException {
        String response;
        try {
            response = proxyClient.send(request.toString());
        } catch (IOException | GeneralSecurityException | ChannelException e) {
            log.warn(UNREACHABLE_LOG, e);
            throw new ServerCallException(UNREACHABLE_MESSAGE, e);
        }

        return ServerResponse.dataOf(response);
    }
}
