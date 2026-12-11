package mx.uv.fei.securevault.proxy.forwarding;


import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import mx.uv.fei.securevault.proxy.config.ProxyConfig;
import mx.uv.fei.securevault.proxy.security.Secret;


public final class CoreSocketFactory {

    public static final String TLS_1_3 = "TLSv1.3";
    public static final String TLS_1_2 = "TLSv1.2";
    private static final String TRUST_STORE_TYPE = "PKCS12";
    private static final String CONTEXT_PROTOCOL = "TLS";
    private static final List<String> ALLOWED_PROTOCOLS = Arrays.asList(TLS_1_3, TLS_1_2);
    private static final String MISSING_TRUST_STORE_MESSAGE = "Trust store not found: ";
    private static final String UNREADABLE_TRUST_STORE_MESSAGE = "Could not load trust store ";
    private static final String NO_TLS_MESSAGE = "The JVM supports neither TLS 1.2 nor TLS 1.3";

    private final SSLContext context;
    private final InetSocketAddress coreAddress;
    private final int connectTimeoutMillis;
    private final int responseTimeoutMillis;

    public CoreSocketFactory(SSLContext context, InetSocketAddress coreAddress, int connectTimeoutMillis,
                             int responseTimeoutMillis) {
        this.context = context;
        this.coreAddress = coreAddress;
        this.connectTimeoutMillis = connectTimeoutMillis;
        this.responseTimeoutMillis = responseTimeoutMillis;
    }

    public static CoreSocketFactory fromConfig(ProxyConfig config) throws IOException, GeneralSecurityException {
        SSLContext context = createContext(Paths.get(config.getTrustStorePath()), config.getTrustStorePassword());
        InetSocketAddress coreAddress = new InetSocketAddress(config.getCoreHost(), config.getCorePort());

        return new CoreSocketFactory(context, coreAddress, config.getConnectTimeoutMillis(),
                config.getResponseTimeoutMillis());
    }

    public static SSLContext createContext(Path trustStorePath, Secret trustStorePassword)
            throws IOException, GeneralSecurityException {
        if (!Files.isRegularFile(trustStorePath)) {
            throw new FileNotFoundException(MISSING_TRUST_STORE_MESSAGE + trustStorePath.toAbsolutePath());
        }
        char[] password = trustStorePassword.copyValue();
        SSLContext context;
        try (InputStream input = Files.newInputStream(trustStorePath)) {
            KeyStore trustStore = KeyStore.getInstance(TRUST_STORE_TYPE);
            trustStore.load(input, password);
            TrustManagerFactory trustManagerFactory =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init(trustStore);
            context = SSLContext.getInstance(CONTEXT_PROTOCOL);
            context.init(null, trustManagerFactory.getTrustManagers(), null);
        } catch (IOException e) {
            throw new IOException(UNREADABLE_TRUST_STORE_MESSAGE + trustStorePath.toAbsolutePath(), e);
        } finally {
            Secret.wipe(password);
        }

        return context;
    }

    public SSLSocket open() throws IOException, NoSuchAlgorithmException {
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket();
        try {
            socket.setEnabledProtocols(selectProtocols(socket.getSupportedProtocols()));
            socket.connect(coreAddress, connectTimeoutMillis);
            socket.setSoTimeout(responseTimeoutMillis);
            socket.startHandshake();
        } catch (IOException | NoSuchAlgorithmException e) {
            socket.close();
            throw e;
        }

        return socket;
    }

    private static String[] selectProtocols(String[] supportedProtocols) throws NoSuchAlgorithmException {
        List<String> enabledProtocols = new ArrayList<>(Arrays.asList(supportedProtocols));
        enabledProtocols.retainAll(ALLOWED_PROTOCOLS);
        if (enabledProtocols.isEmpty()) {
            throw new NoSuchAlgorithmException(NO_TLS_MESSAGE);
        }

        return enabledProtocols.toArray(new String[0]);
    }
}
