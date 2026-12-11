package mx.uv.fei.securevault.client.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import mx.uv.fei.securevault.client.domain.Username;


public final class UserKeyStore {

    private static final Path KEYSTORE_FOLDER = Paths.get(System.getProperty("user.home"), ".securevault");

    private UserKeyStore() {
    }

    public static PrivateKey loadPrivateKey(String username, char[] password)
            throws IOException, GeneralSecurityException {
        Key key = load(username, password).getKey(username, password);
        if (!(key instanceof PrivateKey)) {
            throw new IllegalStateException("El keystore no tiene la llave privada de " + username);
        }
        return (PrivateKey) key;
    }

    public static PublicKey loadPublicKey(String username, char[] password)
            throws IOException, GeneralSecurityException {
        Certificate certificate = load(username, password).getCertificate(username);
        if (certificate == null) {
            throw new IllegalStateException("El keystore no tiene el certificado de " + username);
        }
        return certificate.getPublicKey();
    }

    private static KeyStore load(String username, char[] password)
            throws IOException, GeneralSecurityException {

        Username validatedUsername = new Username(username);
        String validUsername = validatedUsername.getValue();

        Path keyStorePath = KEYSTORE_FOLDER.resolve(validUsername + ".p12");

        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        try (InputStream input = Files.newInputStream(keyStorePath)) {
            keyStore.load(input, password);
        }

        return keyStore;
    }
}