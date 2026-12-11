package mx.uv.fei.securevault.core.security;


import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;


public final class FieldCipher {

    public static final String ALGORITHM = "AES";
    public static final int KEY_BYTES = 32;
    public static final int KEY_BITS = KEY_BYTES * Byte.SIZE;
    public static final int IV_BYTES = 12;
    public static final int TAG_BITS = 128;
    public static final int TAG_BYTES = TAG_BITS / Byte.SIZE;
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String TOO_SHORT_MESSAGE = "Encrypted field is shorter than its IV and tag";
    private static final String UNEXPECTED_LENGTH_MESSAGE = "Cipher wrote a different length than it announced";

    private final SecretKey key;
    private final SecureRandom random;

    public FieldCipher(SecretKey key) {
        this.key = key;
        this.random = new SecureRandom();
    }

    public byte[] encrypt(byte[] plaintext, FieldLocation location) throws GeneralSecurityException {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        Cipher cipher = cipherFor(Cipher.ENCRYPT_MODE, iv, location);
        byte[] sealed = Arrays.copyOf(iv, IV_BYTES + cipher.getOutputSize(plaintext.length));
        int written = cipher.doFinal(plaintext, 0, plaintext.length, sealed, IV_BYTES);
        if (written != sealed.length - IV_BYTES) {
            throw new GeneralSecurityException(UNEXPECTED_LENGTH_MESSAGE);
        }

        return sealed;
    }

    public byte[] decrypt(byte[] sealed, FieldLocation location) throws GeneralSecurityException {
        if (sealed.length < IV_BYTES + TAG_BYTES) {
            throw new AEADBadTagException(TOO_SHORT_MESSAGE);
        }
        byte[] iv = Arrays.copyOf(sealed, IV_BYTES);

        return cipherFor(Cipher.DECRYPT_MODE, iv, location).doFinal(sealed, IV_BYTES, sealed.length - IV_BYTES);
    }

    private Cipher cipherFor(int mode, byte[] iv, FieldLocation location) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(location.toAssociatedData());

        return cipher;
    }
}
