package mx.uv.fei.securevault.core.network;


import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;

import mx.uv.fei.securevault.core.config.AppConfig;
import mx.uv.fei.securevault.core.security.Secret;


public final class TlsServerSocketFactory {

    public static final String TLS_1_3 = "TLSv1.3";
    public static final String TLS_1_2 = "TLSv1.2";
    private static final String KEYSTORE_TYPE = "PKCS12";
    private static final String CONTEXT_PROTOCOL = "TLS";
    private static final int ACCEPT_BACKLOG = 50;
    private static final List<String> ALLOWED_PROTOCOLS = Arrays.asList(TLS_1_3, TLS_1_2);
    private static final String PORT_UNAVAILABLE_MESSAGE = "Could not open port ";
    private static final String HOST_PORT_SEPARATOR = ":";
    private static final String MISSING_KEYSTORE_MESSAGE = "Keystore not found: ";
    private static final String UNREADABLE_KEYSTORE_MESSAGE = "Could not load keystore ";
    private static final String NO_TLS_MESSAGE = "The JVM supports neither TLS 1.2 nor TLS 1.3";

    private TlsServerSocketFactory() {
    }

    public static SSLServerSocket create(AppConfig config) throws IOException, GeneralSecurityException {
        SSLContext context = createContext(config);
        SSLServerSocket serverSocket;
        try {
            InetAddress address = InetAddress.getByName(config.getServerHost());
            serverSocket = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(config.getServerPort(), ACCEPT_BACKLOG, address);
        } catch (IOException e) {
            throw new IOException(PORT_UNAVAILABLE_MESSAGE + config.getServerHost() + HOST_PORT_SEPARATOR
                    + config.getServerPort(), e);
        }
        serverSocket.setEnabledProtocols(selectProtocols(serverSocket.getSupportedProtocols()));

        return serverSocket;
    }

    private static SSLContext createContext(AppConfig config) throws IOException, GeneralSecurityException {
        Path keystorePath = Paths.get(config.getKeystorePath());
        if (!Files.isRegularFile(keystorePath)) {
            throw new FileNotFoundException(MISSING_KEYSTORE_MESSAGE + keystorePath.toAbsolutePath());
        }
        char[] password = config.getKeystorePassword().copyValue();
        SSLContext context;
        try (InputStream input = Files.newInputStream(keystorePath)) {
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            keyStore.load(input, password);
            KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, password);
            context = SSLContext.getInstance(CONTEXT_PROTOCOL);
            context.init(keyManagerFactory.getKeyManagers(), null, null);
        } catch (IOException e) {
            throw new IOException(UNREADABLE_KEYSTORE_MESSAGE + keystorePath.toAbsolutePath(), e);
        } catch (GeneralSecurityException e) {
            throw new GeneralSecurityException(UNREADABLE_KEYSTORE_MESSAGE + keystorePath.toAbsolutePath(), e);
        } finally {
            Secret.wipe(password);
        }

        return context;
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
