package mx.uv.fei.securevault.core.security;


import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;

import mx.uv.fei.securevault.core.domain.OrderSignature;


public final class PublicKeyReader {

    public static final String KEY_ALGORITHM = "RSA";
    public static final BigInteger MIN_PUBLIC_EXPONENT = RSAKeyGenParameterSpec.F4;
    private static final int PARITY_BIT = 0;
    private static final String KEY_SIZE_MESSAGE = "RSA public key size is outside the allowed range";
    private static final String WEAK_EXPONENT_MESSAGE = "RSA public exponent is too small or even";

    private PublicKeyReader() {
    }

    public static RSAPublicKey read(byte[] encoded) throws GeneralSecurityException {
        RSAPublicKey key = (RSAPublicKey) KeyFactory.getInstance(KEY_ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(encoded));
        int keyBits = key.getModulus().bitLength();
        if (keyBits < OrderSignature.MIN_KEY_BITS || keyBits > OrderSignature.MAX_KEY_BITS) {
            throw new InvalidKeyException(KEY_SIZE_MESSAGE);
        }
        BigInteger exponent = key.getPublicExponent();
        if (exponent.compareTo(MIN_PUBLIC_EXPONENT) < 0 || !exponent.testBit(PARITY_BIT)) {
            throw new InvalidKeyException(WEAK_EXPONENT_MESSAGE);
        }

        return key;
    }
}
