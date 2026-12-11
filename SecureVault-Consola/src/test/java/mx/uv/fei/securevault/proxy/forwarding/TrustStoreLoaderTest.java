package mx.uv.fei.securevault.proxy.forwarding;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;

import mx.uv.fei.securevault.proxy.security.Secret;
import mx.uv.fei.securevault.proxy.testing.TestKeystore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class TrustStoreLoaderTest {

    private static final int PINNED_ENTRIES = 1;

    @TempDir
    Path folder;

    private Path keystorePath;
    private Secret password;

    @BeforeEach
    void setUp() throws IOException, InterruptedException {
        keystorePath = TestKeystore.generate(folder, "core.p12");
        password = new Secret(TestKeystore.PASSWORD.toCharArray());
    }

    @Test
    void load_SinglePinnedCertificate_ReturnsOneEntry() throws IOException, GeneralSecurityException {
        Path trustStore = TestKeystore.exportTrustStore(keystorePath, folder.resolve("trust.p12"));

        KeyStore loaded = TrustStoreLoader.load(trustStore, password);

        assertEquals(PINNED_ENTRIES, loaded.size());
    }

    @Test
    void load_StoreWithPrivateKey_ThrowsKeyStoreException() {
        assertThrows(KeyStoreException.class, () -> TrustStoreLoader.load(keystorePath, password));
    }

    @Test
    void load_TwoCertificates_ThrowsKeyStoreException() throws IOException, GeneralSecurityException {
        Path trustStore = TestKeystore.exportTrustStore(keystorePath, folder.resolve("trust.p12"));
        KeyStore twoEntries = TestKeystore.read(trustStore);
        twoEntries.setCertificateEntry("second", twoEntries.getCertificate(twoEntries.aliases().nextElement()));
        try (OutputStream output = Files.newOutputStream(trustStore)) {
            twoEntries.store(output, TestKeystore.PASSWORD.toCharArray());
        }

        assertThrows(KeyStoreException.class, () -> TrustStoreLoader.load(trustStore, password));
    }

    @Test
    void load_MissingFile_ThrowsFileNotFoundException() {
        Path missing = folder.resolve("missing.p12");

        assertThrows(FileNotFoundException.class, () -> TrustStoreLoader.load(missing, password));
    }

    @Test
    void load_WrongPassword_ThrowsIOException() throws IOException, GeneralSecurityException {
        Path trustStore = TestKeystore.exportTrustStore(keystorePath, folder.resolve("trust.p12"));
        Secret wrongPassword = new Secret("wrong-password".toCharArray());

        assertThrows(IOException.class, () -> TrustStoreLoader.load(trustStore, wrongPassword));
    }
}
