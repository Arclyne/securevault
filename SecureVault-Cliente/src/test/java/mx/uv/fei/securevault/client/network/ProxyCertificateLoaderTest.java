package mx.uv.fei.securevault.client.network;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;

import org.junit.jupiter.api.Test;


class ProxyCertificateLoaderTest {

    private static final String RSA_2048_CERTIFICATE = "/certificates/proxy-2048.cer";
    private static final String RSA_3072_CERTIFICATE = "/certificates/proxy-3072.cer";
    private static final String RSA = "RSA";

    @Test
    void load_Rsa2048Certificate_ReturnsRsaKey() throws IOException, GeneralSecurityException, URISyntaxException {
        Path certificate = resource(RSA_2048_CERTIFICATE);

        String algorithm = ProxyCertificateLoader.load(certificate).getAlgorithm();

        assertEquals(RSA, algorithm);
    }

    @Test
    void load_Rsa3072Certificate_ThrowsGeneralSecurityException() throws URISyntaxException {
        Path certificate = resource(RSA_3072_CERTIFICATE);

        assertThrows(GeneralSecurityException.class, () -> ProxyCertificateLoader.load(certificate));
    }

    private static Path resource(String name) throws URISyntaxException {
        return Paths.get(ProxyCertificateLoaderTest.class.getResource(name).toURI());
    }
}
