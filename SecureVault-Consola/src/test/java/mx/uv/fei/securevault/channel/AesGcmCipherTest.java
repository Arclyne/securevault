package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;


class AesGcmCipherTest {

    private static final byte[] PLAINTEXT = "secure-vault".getBytes(StandardCharsets.UTF_8);

    private final AesGcmCipher cipher = TestChannel.cipher();

    @Test
    void newKey_Default_Has256Bits() throws GeneralSecurityException {
        SecretKey key = cipher.newKey();

        assertEquals(ChannelAlgorithms.AES_KEY_BITS, key.getEncoded().length * Byte.SIZE);
    }

    @Test
    void encrypt_SameInputTwice_UsesNewIv() throws GeneralSecurityException {
        SecretKey key = cipher.newKey();
        SealedData first = cipher.encrypt(key, PLAINTEXT, ChannelAlgorithms.requestAad());

        SealedData second = cipher.encrypt(key, PLAINTEXT, ChannelAlgorithms.requestAad());

        assertFalse(Arrays.equals(first.getIv(), second.getIv()));
    }

    @Test
    void decrypt_OtherAad_ThrowsChannelException() throws GeneralSecurityException {
        SecretKey key = cipher.newKey();
        SealedData sealed = cipher.encrypt(key, PLAINTEXT, ChannelAlgorithms.requestAad());

        assertThrows(ChannelException.class, () -> cipher.decrypt(key, sealed, ChannelAlgorithms.responseAad()));
    }
}
