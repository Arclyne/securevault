package mx.uv.fei.securevault.channel;


import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;


public final class KeyWrapper {

    private static final String UNWRAP_FAILED_MESSAGE = "Could not unwrap the message key";

    private KeyWrapper() {
    }

    public static byte[] wrap(SecretKey messageKey, PublicKey proxyKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(ChannelAlgorithms.RSA_TRANSFORMATION);
        cipher.init(Cipher.WRAP_MODE, proxyKey, ChannelAlgorithms.OAEP_PARAMETERS);

        return cipher.wrap(messageKey);
    }

    public static SecretKey unwrap(byte[] wrappedKey, PrivateKey proxyKey) throws ChannelException {
        SecretKey messageKey;
        try {
            Cipher cipher = Cipher.getInstance(ChannelAlgorithms.RSA_TRANSFORMATION);
            cipher.init(Cipher.UNWRAP_MODE, proxyKey, ChannelAlgorithms.OAEP_PARAMETERS);
            messageKey = (SecretKey) cipher.unwrap(wrappedKey, ChannelAlgorithms.AES_ALGORITHM, Cipher.SECRET_KEY);
        } catch (GeneralSecurityException e) {
            throw new ChannelException(UNWRAP_FAILED_MESSAGE, e);
        }

        return messageKey;
    }
}
