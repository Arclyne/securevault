package mx.uv.fei.securevault.client.network;

import java.io.IOException;
import java.security.GeneralSecurityException;


public final class ProxyClientFactory {

    private ProxyClientFactory() {
    }

    public static ProxyClient create(ProxySettings settings) throws IOException, GeneralSecurityException {
        return new ProxyClient(settings.getHost(), settings.getPort(),
                ProxyCertificateLoader.load(settings.getCertificate()));
    }
}
