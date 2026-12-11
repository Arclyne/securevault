package mx.uv.fei.securevault.client.network;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;


public final class ProxyCertificateLoader {

    private static final String CERTIFICATE_TYPE = "X.509";
    private static final int REQUIRED_KEY_BITS = 2048;
    private static final String NOT_RSA_MESSAGE = "El certificado del proxy no contiene una llave RSA.";
    private static final String WRONG_SIZE_MESSAGE = "La llave RSA del proxy debe ser de 2048 bits.";

    private ProxyCertificateLoader() {
    }

    public static PublicKey load(Path certificate) throws IOException, GeneralSecurityException {
        PublicKey publicKey;
        try (InputStream input = Files.newInputStream(certificate)) {
            publicKey = CertificateFactory.getInstance(CERTIFICATE_TYPE).generateCertificate(input).getPublicKey();
        }
        if (!(publicKey instanceof RSAPublicKey)) {
            throw new GeneralSecurityException(NOT_RSA_MESSAGE);
        }
        if (((RSAPublicKey) publicKey).getModulus().bitLength() != REQUIRED_KEY_BITS) {
            throw new GeneralSecurityException(WRONG_SIZE_MESSAGE);
        }

        return publicKey;
    }
}
