package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.AEADBadTagException;

import org.junit.jupiter.api.Test;


public class FieldCipherTest {

    private static final String TABLE = "ordenes";
    private static final String COLUMN = "monto_cifrado";
    private static final String OTHER_COLUMN = "beneficiario_cifrado";
    private static final String ROW_KEY = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String OTHER_ROW_KEY = "9a1d4e7b-2c3f-4b8a-8e6d-5f0c1b2a3d94";
    private static final byte[] PLAINTEXT = "12500.00".getBytes(StandardCharsets.UTF_8);
    private static final int FIRST_CIPHERTEXT_BYTE = FieldCipher.IV_BYTES;
    private static final int FIRST_IV_BYTE = 0;
    private static final int FLIPPED_BIT = 0x01;
    private static final int EXPECTED_IV_BYTES = 12;
    private static final int EXPECTED_TAG_BYTES = 16;
    private static final String KNOWN_SEALED_VALUE = "AQIDBAUGBwgJCgsMkpLGsV7EE56yaanYDV7HEwb39sTYpNJC";

    private final FieldLocation location = new FieldLocation(TABLE, COLUMN, ROW_KEY);
    private final FieldCipher cipher = new FieldCipher(TestSecretKeys.dataKey());

    @Test
    public void decrypt_OwnCiphertext_ReturnsPlaintext() throws Exception {
        byte[] sealed = cipher.encrypt(PLAINTEXT, location);

        byte[] plaintext = cipher.decrypt(sealed, location);

        assertArrayEquals(PLAINTEXT, plaintext);
    }

    @Test
    public void decrypt_KnownSealedValue_ReturnsItsPlaintext() throws Exception {
        byte[] sealed = Base64.getDecoder().decode(KNOWN_SEALED_VALUE);

        byte[] plaintext = cipher.decrypt(sealed, location);

        assertArrayEquals(PLAINTEXT, plaintext);
    }

    @Test
    public void encrypt_AnyPlaintext_AddsIvAndTagLength() throws Exception {
        byte[] sealed = cipher.encrypt(PLAINTEXT, location);

        assertEquals(PLAINTEXT.length + EXPECTED_IV_BYTES + EXPECTED_TAG_BYTES, sealed.length);
    }

    @Test
    public void encrypt_SamePlaintextTwice_ProducesDifferentCiphertexts() throws Exception {
        byte[] first = cipher.encrypt(PLAINTEXT, location);

        byte[] second = cipher.encrypt(PLAINTEXT, location);

        assertFalse(Arrays.equals(first, second));
    }

    @Test
    public void decrypt_FlippedCiphertextBit_ThrowsAeadBadTagException() throws Exception {
        byte[] sealed = flipBit(cipher.encrypt(PLAINTEXT, location), FIRST_CIPHERTEXT_BYTE);

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, location));
    }

    @Test
    public void decrypt_FlippedIvBit_ThrowsAeadBadTagException() throws Exception {
        byte[] sealed = flipBit(cipher.encrypt(PLAINTEXT, location), FIRST_IV_BYTE);

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, location));
    }

    @Test
    public void decrypt_FlippedTagBit_ThrowsAeadBadTagException() throws Exception {
        byte[] encrypted = cipher.encrypt(PLAINTEXT, location);
        byte[] sealed = flipBit(encrypted, encrypted.length - 1);

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, location));
    }

    @Test
    public void decrypt_OtherRow_ThrowsAeadBadTagException() throws Exception {
        byte[] sealed = cipher.encrypt(PLAINTEXT, location);
        FieldLocation otherRow = new FieldLocation(TABLE, COLUMN, OTHER_ROW_KEY);

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, otherRow));
    }

    @Test
    public void decrypt_OtherColumn_ThrowsAeadBadTagException() throws Exception {
        byte[] sealed = cipher.encrypt(PLAINTEXT, location);
        FieldLocation otherColumn = new FieldLocation(TABLE, OTHER_COLUMN, ROW_KEY);

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, otherColumn));
    }

    @Test
    public void decrypt_OtherKey_ThrowsAeadBadTagException() throws Exception {
        byte[] sealed = cipher.encrypt(PLAINTEXT, location);
        FieldCipher otherCipher = new FieldCipher(TestSecretKeys.otherDataKey());

        assertThrows(AEADBadTagException.class, () -> otherCipher.decrypt(sealed, location));
    }

    @Test
    public void decrypt_ShorterThanIvAndTag_ThrowsAeadBadTagException() {
        byte[] sealed = new byte[FieldCipher.IV_BYTES + FieldCipher.TAG_BYTES - 1];

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, location));
    }

    @Test
    public void decrypt_ShorterThanIv_ThrowsAeadBadTagException() {
        byte[] sealed = new byte[FieldCipher.IV_BYTES - 1];

        assertThrows(AEADBadTagException.class, () -> cipher.decrypt(sealed, location));
    }

    @Test
    public void decrypt_EncryptedEmptyValue_ReturnsEmptyValue() throws Exception {
        byte[] sealed = cipher.encrypt(new byte[0], location);

        byte[] plaintext = cipher.decrypt(sealed, location);

        assertEquals(0, plaintext.length);
    }

    private static byte[] flipBit(byte[] sealed, int index) {
        byte[] altered = sealed.clone();
        altered[index] = (byte) (altered[index] ^ FLIPPED_BIT);

        return altered;
    }
}
