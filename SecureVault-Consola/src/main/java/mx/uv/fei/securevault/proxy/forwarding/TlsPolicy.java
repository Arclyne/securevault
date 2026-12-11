package mx.uv.fei.securevault.proxy.forwarding;


import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;


public final class TlsPolicy {

    public static final String TLS_1_3 = "TLSv1.3";
    public static final String TLS_1_2 = "TLSv1.2";
    public static final List<String> ALLOWED_PROTOCOLS = Arrays.asList(TLS_1_3, TLS_1_2);
    public static final List<String> ALLOWED_CIPHER_SUITES = Arrays.asList(
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    private static final String NO_PROTOCOL_MESSAGE = "The JVM supports neither TLS 1.2 nor TLS 1.3";
    private static final String NO_CIPHER_SUITE_MESSAGE = "The JVM supports none of the allowed GCM cipher suites";

    private TlsPolicy() {
    }

    public static void apply(SSLSocket socket) throws SSLException {
        socket.setEnabledProtocols(select(socket.getSupportedProtocols(), ALLOWED_PROTOCOLS, NO_PROTOCOL_MESSAGE));
        socket.setEnabledCipherSuites(select(socket.getSupportedCipherSuites(), ALLOWED_CIPHER_SUITES,
                NO_CIPHER_SUITE_MESSAGE));
    }

    private static String[] select(String[] supported, List<String> allowed, String emptyMessage)
            throws SSLException {
        List<String> enabled = new ArrayList<>(Arrays.asList(supported));
        enabled.retainAll(allowed);
        if (enabled.isEmpty()) {
            throw new SSLException(emptyMessage);
        }

        return enabled.toArray(new String[0]);
    }
}
