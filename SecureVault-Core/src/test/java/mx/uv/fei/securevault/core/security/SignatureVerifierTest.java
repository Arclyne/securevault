package mx.uv.fei.securevault.core.security;


import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.Arrays;

import mx.uv.fei.securevault.core.domain.OrderSignature;
import org.junit.jupiter.api.Test;


public class SignatureVerifierTest {

    private static final byte[] CONTENT = "signed order content".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OTHER_CONTENT = "signed order content!".getBytes(StandardCharsets.US_ASCII);
    private static final int FLIPPED_BYTE = 10;
    private static final int LOWEST_BIT_MASK = 0x01;
    private static final String ELLIPTIC_CURVE = "EC";
    private static final int CURVE_BITS = 256;

    private final SignatureVerifier verifier = new SignatureVerifier();

    private static OrderSignature signatureOf(byte[] bytes) {
        return OrderSignature.of(bytes);
    }

    @Test
    public void verify_SignedByRequester_ReturnsTrue() throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), CONTENT);

        assertTrue(verifier.verify(TestRsaKeys.requester().getPublic(), CONTENT, signatureOf(signature)));
    }

    @Test
    public void verify_ContentChanged_ReturnsFalse() throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), CONTENT);

        assertFalse(verifier.verify(TestRsaKeys.requester().getPublic(), OTHER_CONTENT, signatureOf(signature)));
    }

    @Test
    public void verify_SignedByOtherKey_ReturnsFalse() throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.other().getPrivate(), CONTENT);

        assertFalse(verifier.verify(TestRsaKeys.requester().getPublic(), CONTENT, signatureOf(signature)));
    }

    @Test
    public void verify_SignatureBitFlipped_ReturnsFalse() throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), CONTENT);
        signature[FLIPPED_BYTE] ^= LOWEST_BIT_MASK;

        assertFalse(verifier.verify(TestRsaKeys.requester().getPublic(), CONTENT, signatureOf(signature)));
    }

    @Test
    public void verify_EllipticCurveKey_ThrowsInvalidKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ELLIPTIC_CURVE);
        generator.initialize(CURVE_BITS);
        PublicKey key = generator.generateKeyPair().getPublic();
        OrderSignature signature = signatureOf(TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), CONTENT));

        assertThrows(InvalidKeyException.class, () -> verifier.verify(key, CONTENT, signature));
    }

    @Test
    public void verify_SignatureLongerThanKey_ReturnsFalse() throws Exception {
        byte[] signature = TestRsaKeys.sign(TestRsaKeys.requester().getPrivate(), CONTENT);
        byte[] longer = Arrays.copyOf(signature, OrderSignature.MAX_BYTES);

        assertFalse(verifier.verify(TestRsaKeys.requester().getPublic(), CONTENT, signatureOf(longer)));
    }
}
