package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import org.junit.jupiter.api.Test;


class TlsPolicyTest {

    private static final String CONTEXT_PROTOCOL = "TLS";
    private static final String GCM_MARKER = "_GCM_";
    private static final String FORWARD_SECRET_TLS_1_2_PREFIX = "TLS_ECDHE_";
    private static final String TLS_1_3_PREFIX = "TLS_AES_";

    @Test
    void apply_DefaultSocket_EnablesOnlyGcmSuites() throws IOException, GeneralSecurityException {
        try (SSLSocket socket = newSocket()) {
            TlsPolicy.apply(socket);

            assertTrue(Arrays.stream(socket.getEnabledCipherSuites()).allMatch(suite -> suite.contains(GCM_MARKER)));
        }
    }

    @Test
    void apply_DefaultSocket_EnablesOnlyForwardSecretSuites() throws IOException, GeneralSecurityException {
        try (SSLSocket socket = newSocket()) {
            TlsPolicy.apply(socket);

            assertTrue(Arrays.stream(socket.getEnabledCipherSuites()).allMatch(this::isForwardSecret));
        }
    }

    @Test
    void apply_DefaultSocket_EnablesOnlyTls12AndTls13() throws IOException, GeneralSecurityException {
        try (SSLSocket socket = newSocket()) {
            TlsPolicy.apply(socket);

            assertTrue(Arrays.asList(TlsPolicy.TLS_1_3, TlsPolicy.TLS_1_2)
                    .containsAll(Arrays.asList(socket.getEnabledProtocols())));
        }
    }

    private boolean isForwardSecret(String suite) {
        return suite.startsWith(FORWARD_SECRET_TLS_1_2_PREFIX) || suite.startsWith(TLS_1_3_PREFIX);
    }

    private SSLSocket newSocket() throws IOException, GeneralSecurityException {
        SSLContext context = SSLContext.getInstance(CONTEXT_PROTOCOL);
        context.init(null, null, null);

        return (SSLSocket) context.getSocketFactory().createSocket();
    }
}
