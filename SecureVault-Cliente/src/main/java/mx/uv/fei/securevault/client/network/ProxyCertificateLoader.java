
package mx.uv.fei.securevault.client.network;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;

public final class ProxyCertificateLoader {

    private static final String CERTIFICATE_RESOURCE =
            "/certificate/proxy.cer";

    private ProxyCertificateLoader() {
    }

    public static PublicKey load()
            throws IOException, GeneralSecurityException {

        try (InputStream input =
                     ProxyCertificateLoader.class.getResourceAsStream(
                             CERTIFICATE_RESOURCE)) {

            if (input == null) {
                throw new IOException(
                        "No se encontró el certificado del Proxy.");
            }

            CertificateFactory factory =
                    CertificateFactory.getInstance("X.509");

            X509Certificate certificate =
                    (X509Certificate) factory.generateCertificate(input);

            PublicKey publicKey = certificate.getPublicKey();

            if (!(publicKey instanceof RSAPublicKey)) {
                throw new GeneralSecurityException(
                        "El certificado no contiene una llave RSA.");
            }

            RSAPublicKey rsaPublicKey = (RSAPublicKey) publicKey;

            if (rsaPublicKey.getModulus().bitLength() != 2048) {
                throw new GeneralSecurityException(
                        "La llave RSA debe ser de 2048 bits.");
            }

            return publicKey;
        }
    }
}
