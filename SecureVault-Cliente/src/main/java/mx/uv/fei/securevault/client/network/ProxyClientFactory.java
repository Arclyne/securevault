
package mx.uv.fei.securevault.client.network;

import java.security.GeneralSecurityException;
import java.security.PublicKey;

public final class ProxyClientFactory {

    private ProxyClientFactory() {
    }

    public static ProxyClient create()
            throws Exception {

        PublicKey proxyPublicKey =
                ProxyCertificateLoader.load();

        return new ProxyClient(
                "127.0.0.1",
                9500,
                proxyPublicKey
        );
    }
}
