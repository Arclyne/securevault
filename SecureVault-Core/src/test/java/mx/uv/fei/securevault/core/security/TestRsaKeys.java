package mx.uv.fei.securevault.core.security;


import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.RSAPublicKeySpec;


public final class TestRsaKeys {

    public static final int KEY_BITS = 3072;
    private static final String ALGORITHM = "RSA";
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final int LOWEST_BIT = 0;
    private static KeyPair requester;
    private static KeyPair other;

    private TestRsaKeys() {
    }

    public static synchronized KeyPair requester() throws GeneralSecurityException {
        if (requester == null) {
            requester = generate();
        }

        return requester;
    }

    public static synchronized KeyPair other() throws GeneralSecurityException {
        if (other == null) {
            other = generate();
        }

        return other;
    }

    public static byte[] sign(PrivateKey key, byte[] content) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(SIGNATURE_ALGORITHM);
        signer.initSign(key);
        signer.update(content);

        return signer.sign();
    }

    public static byte[] encodedKeyWithBits(int bits) throws GeneralSecurityException {
        return encodedKey(bits, RSAKeyGenParameterSpec.F4);
    }

    public static byte[] encodedKeyWithExponent(BigInteger exponent) throws GeneralSecurityException {
        return encodedKey(KEY_BITS, exponent);
    }

    private static byte[] encodedKey(int bits, BigInteger exponent) throws GeneralSecurityException {
        BigInteger modulus = BigInteger.ONE.shiftLeft(bits - 1).setBit(LOWEST_BIT);

        return KeyFactory.getInstance(ALGORITHM).generatePublic(new RSAPublicKeySpec(modulus, exponent)).getEncoded();
    }

    private static KeyPair generate() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
        generator.initialize(KEY_BITS);

        return generator.generateKeyPair();
    }
}
