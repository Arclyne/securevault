package mx.uv.fei.securevault.client.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Collections;

import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;


class RequesterSignatureCheckTest {

    private static final int KEY_SIZE = 2048;
    private static final byte[] CONTENT =
            "%PDF-1.7 SecureVault test document".getBytes(StandardCharsets.US_ASCII);
    private static final String CONTENT_HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final String OTHER_HASH = "65a7fff4b8a29049ce83214f49bbe322c28957206bfd5adc139b0a46c59d5668";

    private static KeyPair requesterKeys;
    private static KeyPair otherKeys;

    @BeforeAll
    static void createKeys() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(KEY_SIZE);
        requesterKeys = generator.generateKeyPair();
        otherKeys = generator.generateKeyPair();
    }

    @Test
    void verify_SignedByRequester_ReturnsValid() throws GeneralSecurityException {
        OrderDetail order = signedOrder(CONTENT_HASH, requesterKeys, requesterKeys.getPublic().getEncoded());

        assertEquals(SignatureVerdict.VALID, RequesterSignatureCheck.verify(order));
    }

    @Test
    void verify_SignedByOtherKey_ReturnsInvalidSignature() throws GeneralSecurityException {
        OrderDetail order = signedOrder(CONTENT_HASH, otherKeys, requesterKeys.getPublic().getEncoded());

        assertEquals(SignatureVerdict.INVALID_SIGNATURE, RequesterSignatureCheck.verify(order));
    }

    @Test
    void verify_HashDoesNotMatchContent_ReturnsDocumentMismatch() throws GeneralSecurityException {
        OrderDetail order = signedOrder(OTHER_HASH, requesterKeys, requesterKeys.getPublic().getEncoded());

        assertEquals(SignatureVerdict.DOCUMENT_MISMATCH, RequesterSignatureCheck.verify(order));
    }

    @Test
    void verify_UnreadablePublicKey_ReturnsUnreadableKey() throws GeneralSecurityException {
        OrderDetail order = signedOrder(CONTENT_HASH, requesterKeys, new byte[]{1, 2, 3});

        assertEquals(SignatureVerdict.UNREADABLE_KEY, RequesterSignatureCheck.verify(order));
    }

    @Test
    void verify_TruncatedSignature_ReturnsInvalidSignature() {
        OrderDetail order = orderWith(CONTENT_HASH, new byte[]{1, 2, 3}, requesterKeys.getPublic().getEncoded());

        assertEquals(SignatureVerdict.INVALID_SIGNATURE, RequesterSignatureCheck.verify(order));
    }

    private static OrderDetail signedOrder(String hash, KeyPair signer, byte[] publicKey)
            throws GeneralSecurityException {
        String text = orderWith(hash, new byte[0], publicKey).toSignedOrderText();

        return orderWith(hash, DigitalSigner.sign(text, signer.getPrivate()), publicKey);
    }

    private static OrderDetail orderWith(String hash, byte[] signature, byte[] publicKey) {
        return new OrderDetail("3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71", "operador1", "PENDIENTE", "1500.00",
                "José Pérez", "Pago", "2026-12-11T17:05:00.123Z",
                Collections.singletonList(new ReceivedDocument("factura.pdf", hash, CONTENT)), signature, publicKey);
    }
}
