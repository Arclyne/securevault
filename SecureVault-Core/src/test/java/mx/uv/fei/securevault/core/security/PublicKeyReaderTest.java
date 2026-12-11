package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;

import mx.uv.fei.securevault.core.domain.OrderSignature;
import org.junit.jupiter.api.Test;


public class PublicKeyReaderTest {

    private static final String ELLIPTIC_CURVE = "EC";
    private static final int CURVE_BITS = 256;
    private static final int WEAK_KEY_BITS = 1024;
    private static final BigInteger SMALL_EXPONENT = BigInteger.valueOf(3);
    private static final BigInteger TWO = BigInteger.valueOf(2);
    private static final BigInteger EVEN_EXPONENT = PublicKeyReader.MIN_PUBLIC_EXPONENT.add(BigInteger.ONE);
    private static final BigInteger NEXT_ODD_EXPONENT = PublicKeyReader.MIN_PUBLIC_EXPONENT.add(TWO);
    private static final byte[] NOT_A_KEY = "not a key".getBytes(StandardCharsets.US_ASCII);

    @Test
    public void read_GeneratedKey_KeepsModulus() throws Exception {
        byte[] encoded = TestRsaKeys.requester().getPublic().getEncoded();

        assertEquals(TestRsaKeys.KEY_BITS, PublicKeyReader.read(encoded).getModulus().bitLength());
    }

    @Test
    public void read_SmallestAllowedSize_KeepsModulus() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithBits(OrderSignature.MIN_KEY_BITS);

        assertEquals(OrderSignature.MIN_KEY_BITS, PublicKeyReader.read(encoded).getModulus().bitLength());
    }

    @Test
    public void read_LargestAllowedSize_KeepsModulus() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithBits(OrderSignature.MAX_KEY_BITS);

        assertEquals(OrderSignature.MAX_KEY_BITS, PublicKeyReader.read(encoded).getModulus().bitLength());
    }

    @Test
    public void read_OneBitBelowMinimum_ThrowsInvalidKey() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithBits(OrderSignature.MIN_KEY_BITS - 1);

        assertThrows(InvalidKeyException.class, () -> PublicKeyReader.read(encoded));
    }

    @Test
    public void read_OneBitAboveMaximum_ThrowsInvalidKey() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithBits(OrderSignature.MAX_KEY_BITS + 1);

        assertThrows(InvalidKeyException.class, () -> PublicKeyReader.read(encoded));
    }

    @Test
    public void read_WeakKey_ThrowsInvalidKey() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithBits(WEAK_KEY_BITS);

        assertThrows(InvalidKeyException.class, () -> PublicKeyReader.read(encoded));
    }

    @Test
    public void read_EllipticCurveKey_ThrowsGeneralSecurity() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ELLIPTIC_CURVE);
        generator.initialize(CURVE_BITS);
        byte[] encoded = generator.generateKeyPair().getPublic().getEncoded();

        assertThrows(GeneralSecurityException.class, () -> PublicKeyReader.read(encoded));
    }

    @Test
    public void read_SmallExponent_ThrowsInvalidKey() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithExponent(SMALL_EXPONENT);

        assertThrows(InvalidKeyException.class, () -> PublicKeyReader.read(encoded));
    }

    @Test
    public void read_EvenExponent_ThrowsInvalidKey() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithExponent(EVEN_EXPONENT);

        assertThrows(InvalidKeyException.class, () -> PublicKeyReader.read(encoded));
    }

    @Test
    public void read_LargerOddExponent_KeepsExponent() throws Exception {
        byte[] encoded = TestRsaKeys.encodedKeyWithExponent(NEXT_ODD_EXPONENT);

        assertEquals(NEXT_ODD_EXPONENT, PublicKeyReader.read(encoded).getPublicExponent());
    }

    @Test
    public void read_NotAKey_ThrowsGeneralSecurity() {
        assertThrows(GeneralSecurityException.class, () -> PublicKeyReader.read(NOT_A_KEY));
    }
}
