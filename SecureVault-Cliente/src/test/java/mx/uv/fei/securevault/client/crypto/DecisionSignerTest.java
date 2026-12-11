package mx.uv.fei.securevault.client.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collections;

import mx.uv.fei.securevault.client.domain.Decision;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.ReceivedDocument;
import mx.uv.fei.securevault.client.domain.SignedDecision;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;


class DecisionSignerTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:05:00.123Z");
    private static final String HASH = "479ce52af8bf5413eb1b9f8e6dda3420103cccd60aee1d7822dcb2e8e63c17fa";
    private static final String DECISION_TEXT = "operador1|3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71|1500.00|"
            + "José Pérez|Pago de factura 12\nmarzo|" + HASH + "|APROBADA|2026-12-11T17:05:00.123Z";

    private static KeyPair authorizerKeys;

    @BeforeAll
    static void createKeys() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        authorizerKeys = generator.generateKeyPair();
    }

    @Test
    void sign_FixedClock_UsesClockAsDecidedAt() throws GeneralSecurityException {
        assertEquals("2026-12-11T17:05:00.123Z", signApproval().getDecidedAt());
    }

    @Test
    void sign_Approval_SignsCoreDecisionText() throws GeneralSecurityException {
        byte[] signature = signApproval().getSignature();

        assertTrue(DigitalSigner.verify(DECISION_TEXT, signature, authorizerKeys.getPublic()));
    }

    @Test
    void sign_Approval_KeepsOrderFolio() throws GeneralSecurityException {
        assertEquals("3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71", signApproval().getFolio());
    }

    private static SignedDecision signApproval() throws GeneralSecurityException {
        DecisionSigner signer = new DecisionSigner(Clock.fixed(NOW, ZoneOffset.UTC), authorizerKeys.getPrivate());

        return signer.sign(order(), Decision.APPROVE);
    }

    private static OrderDetail order() {
        ReceivedDocument document = new ReceivedDocument("factura.pdf", HASH,
                "%PDF-1.7 SecureVault test document".getBytes(StandardCharsets.US_ASCII));

        return new OrderDetail("3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71", "operador1", "PENDIENTE", "1500.00",
                "José Pérez", "Pago de factura 12\nmarzo", "2026-12-11T17:00:00.000Z",
                Collections.singletonList(document), new byte[0], new byte[0]);
    }
}
