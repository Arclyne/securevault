
package mx.uv.fei.securevault.client.network;

import org.junit.jupiter.api.Test;

import java.security.PublicKey;

import static org.junit.jupiter.api.Assertions.*;

class ProxyCertificateLoaderTest {

    @Test
    void shouldLoadProxyPublicKey() throws Exception {

        PublicKey publicKey = ProxyCertificateLoader.load();

        assertNotNull(publicKey);
        assertEquals("RSA", publicKey.getAlgorithm());
    }
}
