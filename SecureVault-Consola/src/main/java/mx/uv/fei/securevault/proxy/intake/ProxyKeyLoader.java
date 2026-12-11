package mx.uv.fei.securevault.proxy.intake;


import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateKey;

import mx.uv.fei.securevault.channel.ChannelAlgorithms;
import mx.uv.fei.securevault.proxy.security.Secret;


public final class ProxyKeyLoader {

    public static final String KEYSTORE_TYPE = "PKCS12";
    private static final String MISSING_KEYSTORE_MESSAGE = "Proxy keystore not found: ";
    private static final String UNREADABLE_KEYSTORE_MESSAGE = "Could not load proxy keystore ";
    private static final String MISSING_ALIAS_MESSAGE = "No private key under alias: ";
    private static final String NOT_RSA_2048_MESSAGE = "Proxy key must be an RSA 2048 private key: ";

    private ProxyKeyLoader() {
    }

    public static PrivateKey load(Path keystorePath, String alias, Secret password)
            throws IOException, GeneralSecurityException {
        if (!Files.isRegularFile(keystorePath)) {
            throw new FileNotFoundException(MISSING_KEYSTORE_MESSAGE + keystorePath.toAbsolutePath());
        }
        char[] passwordCharacters = password.copyValue();
        Key key;
        try {
            key = readKeyStore(keystorePath, passwordCharacters).getKey(alias, passwordCharacters);
        } finally {
            Secret.wipe(passwordCharacters);
        }
        requireRsa2048(key, alias);

        return (PrivateKey) key;
    }

    private static KeyStore readKeyStore(Path keystorePath, char[] password)
            throws IOException, GeneralSecurityException {
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
        try (InputStream input = Files.newInputStream(keystorePath)) {
            keyStore.load(input, password);
        } catch (IOException e) {
            throw new IOException(UNREADABLE_KEYSTORE_MESSAGE + keystorePath.toAbsolutePath(), e);
        }

        return keyStore;
    }

    private static void requireRsa2048(Key key, String alias) throws KeyStoreException {
        if (key == null) {
            throw new KeyStoreException(MISSING_ALIAS_MESSAGE + alias);
        }
        if (!(key instanceof RSAPrivateKey)
                || ((RSAPrivateKey) key).getModulus().bitLength() != ChannelAlgorithms.RSA_KEY_BITS) {
            throw new KeyStoreException(NOT_RSA_2048_MESSAGE + alias);
        }
    }
}
