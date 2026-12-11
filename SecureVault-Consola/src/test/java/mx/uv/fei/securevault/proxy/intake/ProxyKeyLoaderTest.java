package mx.uv.fei.securevault.proxy.intake;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateKey;

import mx.uv.fei.securevault.channel.ChannelAlgorithms;
import mx.uv.fei.securevault.proxy.security.Secret;
import mx.uv.fei.securevault.proxy.testing.TestKeystore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class ProxyKeyLoaderTest {

    private static final String KEYSTORE_FILE = "proxy.p12";
    private static final int LARGER_KEY_BITS = 3072;
    private static final String WRONG_PASSWORD = "wrong-password";
    private static final String UNKNOWN_ALIAS = "unknown-alias";

    @TempDir
    Path folder;

    @Test
    void load_Rsa2048Keystore_ReturnsKeyOfExpectedSize()
            throws IOException, InterruptedException, GeneralSecurityException {
        Path keystore = TestKeystore.generate(folder, KEYSTORE_FILE);

        PrivateKey key = ProxyKeyLoader.load(keystore, TestKeystore.KEY_ALIAS, password());

        assertEquals(ChannelAlgorithms.RSA_KEY_BITS, ((RSAPrivateKey) key).getModulus().bitLength());
    }

    @Test
    void load_Rsa3072Keystore_ThrowsKeyStoreException() throws IOException, InterruptedException {
        Path keystore = TestKeystore.generate(folder, KEYSTORE_FILE, LARGER_KEY_BITS);

        assertThrows(KeyStoreException.class, () -> ProxyKeyLoader.load(keystore, TestKeystore.KEY_ALIAS, password()));
    }

    @Test
    void load_UnknownAlias_ThrowsKeyStoreException() throws IOException, InterruptedException {
        Path keystore = TestKeystore.generate(folder, KEYSTORE_FILE);

        assertThrows(KeyStoreException.class, () -> ProxyKeyLoader.load(keystore, UNKNOWN_ALIAS, password()));
    }

    @Test
    void load_MissingFile_ThrowsFileNotFoundException() {
        Path missing = folder.resolve(KEYSTORE_FILE);

        assertThrows(FileNotFoundException.class,
                () -> ProxyKeyLoader.load(missing, TestKeystore.KEY_ALIAS, password()));
    }

    @Test
    void load_WrongPassword_ThrowsIOException() throws IOException, InterruptedException {
        Path keystore = TestKeystore.generate(folder, KEYSTORE_FILE);
        Secret wrongPassword = new Secret(WRONG_PASSWORD.toCharArray());

        assertThrows(IOException.class, () -> ProxyKeyLoader.load(keystore, TestKeystore.KEY_ALIAS, wrongPassword));
    }

    @Test
    void load_ValidKeystore_KeepsCallerPassword()
            throws IOException, InterruptedException, GeneralSecurityException {
        Path keystore = TestKeystore.generate(folder, KEYSTORE_FILE);
        Secret password = password();

        ProxyKeyLoader.load(keystore, TestKeystore.KEY_ALIAS, password);

        assertArrayEquals(TestKeystore.PASSWORD.toCharArray(), password.copyValue());
    }

    private static Secret password() {
        return new Secret(TestKeystore.PASSWORD.toCharArray());
    }
}
