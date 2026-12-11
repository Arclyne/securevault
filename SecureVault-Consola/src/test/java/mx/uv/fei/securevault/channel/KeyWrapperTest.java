package mx.uv.fei.securevault.channel;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;


class KeyWrapperTest {

    private static final String JAVA_DEFAULT_OAEP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int SHORT_KEY_BYTES = 16;

    @Test
    void wrap_AesKey_ProducesOneRsaBlock() throws GeneralSecurityException {
        SecretKey key = TestChannel.cipher().newKey();

        byte[] wrapped = KeyWrapper.wrap(key, TestChannel.proxyKeys().getPublic());

        assertEquals(ChannelAlgorithms.WRAPPED_KEY_BYTES, wrapped.length);
    }

    @Test
    void unwrap_KeyWrappedWithSha1MaskFunction_ThrowsChannelException() throws GeneralSecurityException {
        Cipher defaultOaep = Cipher.getInstance(JAVA_DEFAULT_OAEP);
        defaultOaep.init(Cipher.WRAP_MODE, TestChannel.proxyKeys().getPublic());
        byte[] wrapped = defaultOaep.wrap(TestChannel.cipher().newKey());

        assertThrows(ChannelException.class, () -> KeyWrapper.unwrap(wrapped, TestChannel.proxyKeys().getPrivate()));
    }

    @Test
    void unwrap_EmptyKey_ThrowsChannelException() throws GeneralSecurityException {
        byte[] wrapped = encryptRaw(new byte[0]);

        assertThrows(ChannelException.class, () -> KeyWrapper.unwrap(wrapped, TestChannel.proxyKeys().getPrivate()));
    }

    @Test
    void unwrap_128BitKey_ThrowsChannelException() throws GeneralSecurityException {
        byte[] wrapped = encryptRaw(new byte[SHORT_KEY_BYTES]);

        assertThrows(ChannelException.class, () -> KeyWrapper.unwrap(wrapped, TestChannel.proxyKeys().getPrivate()));
    }

    private byte[] encryptRaw(byte[] rawKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(ChannelAlgorithms.RSA_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, TestChannel.proxyKeys().getPublic(), ChannelAlgorithms.OAEP_PARAMETERS);

        return cipher.doFinal(rawKey);
    }
}
