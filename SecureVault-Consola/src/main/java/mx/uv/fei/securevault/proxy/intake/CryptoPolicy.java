package mx.uv.fei.securevault.proxy.intake;


import java.security.NoSuchAlgorithmException;

import javax.crypto.Cipher;

import mx.uv.fei.securevault.channel.ChannelAlgorithms;


public final class CryptoPolicy {

    private CryptoPolicy() {
    }

    public static boolean allowsChannelAes() throws NoSuchAlgorithmException {
        return Cipher.getMaxAllowedKeyLength(ChannelAlgorithms.AES_ALGORITHM) >= ChannelAlgorithms.AES_KEY_BITS;
    }
}
