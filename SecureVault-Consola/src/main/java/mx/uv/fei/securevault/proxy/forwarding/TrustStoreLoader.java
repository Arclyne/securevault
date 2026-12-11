package mx.uv.fei.securevault.proxy.forwarding;


import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.util.Collections;
import java.util.List;

import mx.uv.fei.securevault.proxy.security.Secret;


public final class TrustStoreLoader {

    public static final String TRUST_STORE_TYPE = "PKCS12";
    private static final int PINNED_CERTIFICATE_COUNT = 1;
    private static final String MISSING_TRUST_STORE_MESSAGE = "Trust store not found: ";
    private static final String UNREADABLE_TRUST_STORE_MESSAGE = "Could not load trust store ";
    private static final String NOT_PINNED_MESSAGE =
            "Trust store must contain exactly one trusted certificate and no private keys: ";

    private TrustStoreLoader() {
    }

    public static KeyStore load(Path trustStorePath, Secret trustStorePassword)
            throws IOException, GeneralSecurityException {
        if (!Files.isRegularFile(trustStorePath)) {
            throw new FileNotFoundException(MISSING_TRUST_STORE_MESSAGE + trustStorePath.toAbsolutePath());
        }
        char[] password = trustStorePassword.copyValue();
        KeyStore trustStore = KeyStore.getInstance(TRUST_STORE_TYPE);
        try (InputStream input = Files.newInputStream(trustStorePath)) {
            trustStore.load(input, password);
        } catch (IOException e) {
            throw new IOException(UNREADABLE_TRUST_STORE_MESSAGE + trustStorePath.toAbsolutePath(), e);
        } finally {
            Secret.wipe(password);
        }
        requireSinglePinnedCertificate(trustStore, trustStorePath);

        return trustStore;
    }

    private static void requireSinglePinnedCertificate(KeyStore trustStore, Path trustStorePath)
            throws KeyStoreException {
        List<String> aliases = Collections.list(trustStore.aliases());
        if (aliases.size() != PINNED_CERTIFICATE_COUNT || !trustStore.isCertificateEntry(aliases.get(0))) {
            throw new KeyStoreException(NOT_PINNED_MESSAGE + trustStorePath.toAbsolutePath());
        }
    }
}
