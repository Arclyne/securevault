package mx.uv.fei.securevault.proxy.forwarding;


import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;


public final class CoreSocketFactory {

    private static final String CONTEXT_PROTOCOL = "TLS";

    private final SSLContext context;
    private final InetSocketAddress coreAddress;
    private final int connectTimeoutMillis;
    private final int readTimeoutMillis;

    public CoreSocketFactory(SSLContext context, InetSocketAddress coreAddress, int connectTimeoutMillis,
                             int readTimeoutMillis) {
        this.context = context;
        this.coreAddress = coreAddress;
        this.connectTimeoutMillis = connectTimeoutMillis;
        this.readTimeoutMillis = readTimeoutMillis;
    }

    public static SSLContext createContext(KeyStore trustStore) throws GeneralSecurityException {
        TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        SSLContext context = SSLContext.getInstance(CONTEXT_PROTOCOL);
        context.init(null, trustManagerFactory.getTrustManagers(), null);

        return context;
    }

    public SSLSocket open() throws IOException {
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket();
        try {
            TlsPolicy.apply(socket);
            socket.connect(coreAddress, connectTimeoutMillis);
            socket.setSoTimeout(readTimeoutMillis);
            socket.startHandshake();
        } catch (IOException e) {
            socket.close();
            throw e;
        }

        return socket;
    }
}
