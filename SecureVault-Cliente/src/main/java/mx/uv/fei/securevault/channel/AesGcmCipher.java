package mx.uv.fei.securevault.channel;


import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;


public final class AesGcmCipher {

    private static final String DECRYPT_FAILED_MESSAGE = "Could not decrypt the message";

    private final SecureRandom random;

    public AesGcmCipher(SecureRandom random) {
        this.random = random;
    }

    public SecretKey newKey() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance(ChannelAlgorithms.AES_ALGORITHM);
        generator.init(ChannelAlgorithms.AES_KEY_BITS, random);

        return generator.generateKey();
    }

    public SealedData encrypt(SecretKey key, byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        byte[] iv = new byte[ChannelAlgorithms.IV_BYTES];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance(ChannelAlgorithms.AES_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(ChannelAlgorithms.TAG_BITS, iv));
        cipher.updateAAD(aad);

        return new SealedData(iv, cipher.doFinal(plaintext));
    }

    public byte[] decrypt(SecretKey key, SealedData sealed, byte[] aad) throws ChannelException {
        byte[] plaintext;
        try {
            Cipher cipher = Cipher.getInstance(ChannelAlgorithms.AES_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(ChannelAlgorithms.TAG_BITS, sealed.getIv()));
            cipher.updateAAD(aad);
            plaintext = cipher.doFinal(sealed.getCiphertext());
        } catch (GeneralSecurityException e) {
            throw new ChannelException(DECRYPT_FAILED_MESSAGE, e);
        }

        return plaintext;
    }
}
