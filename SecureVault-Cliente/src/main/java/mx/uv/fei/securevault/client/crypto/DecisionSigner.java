package mx.uv.fei.securevault.client.crypto;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.Clock;

import mx.uv.fei.securevault.client.domain.Decision;
import mx.uv.fei.securevault.client.domain.DecisionTimestamp;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.SignedDecision;


public final class DecisionSigner {

    private final Clock clock;
    private final PrivateKey privateKey;

    public DecisionSigner(Clock clock, PrivateKey privateKey) {
        this.clock = clock;
        this.privateKey = privateKey;
    }

    public SignedDecision sign(OrderDetail order, Decision decision) throws GeneralSecurityException {
        String decidedAt = DecisionTimestamp.of(clock.instant());
        byte[] signature = DigitalSigner.sign(order.toSignedDecisionText(decision, decidedAt), privateKey);

        return new SignedDecision(order.getFolio(), decision, decidedAt, signature);
    }
}
