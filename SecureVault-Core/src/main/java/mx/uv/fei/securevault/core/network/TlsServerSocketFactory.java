package mx.uv.fei.securevault.core.network;


import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.KeystoreSettings;
import mx.uv.fei.securevault.core.config.NetworkSettings;


public final class TlsServerSocketFactory {

    public static final String TLS_1_3 = "TLSv1.3";
    public static final String TLS_1_2 = "TLSv1.2";
    private static final String KEYSTORE_TYPE = "PKCS12";
    private static final String CONTEXT_PROTOCOL = "TLS";
    private static final int ACCEPT_BACKLOG = 50;
    private static final char CLEARED_CHARACTER = '\0';
    private static final List<String> ALLOWED_PROTOCOLS = Arrays.asList(TLS_1_3, TLS_1_2);

    private TlsServerSocketFactory() {
    }

    public static SSLServerSocket create(NetworkSettings network, KeystoreSettings keystore) throws TlsSetupException {
        SSLContext context = createContext(keystore);
        SSLServerSocket serverSocket;
        try {
            InetAddress address = InetAddress.getByName(network.getHost());
            serverSocket = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(network.getPort(), ACCEPT_BACKLOG, address);
        } catch (IOException e) {
            throw new TlsSetupException("No se pudo abrir el puerto " + network.getHost() + ":" + network.getPort(), e);
        }
        serverSocket.setEnabledProtocols(selectProtocols(serverSocket.getSupportedProtocols()));

        return serverSocket;
    }

    private static SSLContext createContext(KeystoreSettings keystore) throws TlsSetupException {
        Path keystorePath = Paths.get(keystore.getPath());
        if (!Files.isRegularFile(keystorePath)) {
            throw new TlsSetupException("No existe el keystore: " + keystorePath.toAbsolutePath());
        }
        char[] password = keystore.copyPassword();
        SSLContext context;
        try (InputStream input = Files.newInputStream(keystorePath)) {
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            keyStore.load(input, password);
            KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, password);
            context = SSLContext.getInstance(CONTEXT_PROTOCOL);
            context.init(keyManagerFactory.getKeyManagers(), null, null);
        } catch (IOException | GeneralSecurityException e) {
            throw new TlsSetupException("No se pudo cargar el keystore " + keystorePath.toAbsolutePath(), e);
        } finally {
            Arrays.fill(password, CLEARED_CHARACTER);
        }

        return context;
    }

    private static String[] selectProtocols(String[] supportedProtocols) throws TlsSetupException {
        List<String> enabledProtocols = new ArrayList<>(Arrays.asList(supportedProtocols));
        enabledProtocols.retainAll(ALLOWED_PROTOCOLS);
        if (enabledProtocols.isEmpty()) {
            throw new TlsSetupException("La JVM no soporta TLS 1.2 ni TLS 1.3");
        }

        return enabledProtocols.toArray(new String[0]);
    }
}
