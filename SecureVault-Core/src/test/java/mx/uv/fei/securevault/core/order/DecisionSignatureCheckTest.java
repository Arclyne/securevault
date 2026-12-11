package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import org.junit.jupiter.api.Test;


public class DecisionSignatureCheckTest {

    private static final Instant DECIDED_AT = OrderTimestamp.of(TestDecisions.DECIDED_AT).getInstant();
    private static final Duration ONE_MILLISECOND = Duration.ofMillis(1);
    private static final byte[] NOT_A_KEY = {1, 2, 3};
    private static final byte[] SHORT_SIGNATURE = {1, 2, 3};

    private final DecisionSignatureCheck check = new DecisionSignatureCheck(new SignatureVerifier());

    @Test
    public void requireSigned_PendingOrderWithoutDecision_Passes() throws Exception {
        OpenedOrder pending = TestOrders.opened();

        assertDoesNotThrow(() -> check.requireSigned(pending, Optional.empty()));
    }

    @Test
    public void requireSigned_ApprovedOrderSignedByAuthorizer_Passes() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        Optional<StoredDecision> decision = decisionSigned(Decision.APPROVE, DECIDED_AT);

        assertDoesNotThrow(() -> check.requireSigned(approved, decision));
    }

    @Test
    public void requireSigned_RejectedOrderSignedByAuthorizer_Passes() throws Exception {
        OpenedOrder rejected = withStatus(OrderStatus.REJECTED);
        Optional<StoredDecision> decision = decisionSigned(Decision.REJECT, DECIDED_AT);

        assertDoesNotThrow(() -> check.requireSigned(rejected, decision));
    }

    @Test
    public void requireSigned_ApprovedOrderWithoutDecision_ReportsDecisionMissing() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);

        assertEquals(OrderTampering.DECISION_MISSING, tamperingOf(approved, Optional.empty()));
    }

    @Test
    public void requireSigned_PendingOrderWithDecision_ReportsDecisionMissing() throws Exception {
        OpenedOrder pending = TestOrders.opened();

        assertEquals(OrderTampering.DECISION_MISSING,
                tamperingOf(pending, decisionSigned(Decision.APPROVE, DECIDED_AT)));
    }

    @Test
    public void requireSigned_StatusChangedAfterSigning_ReportsInvalidSignature() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);

        assertEquals(OrderTampering.AUTHORIZER_SIGNATURE_INVALID,
                tamperingOf(approved, decisionSigned(Decision.REJECT, DECIDED_AT)));
    }

    @Test
    public void requireSigned_DecisionTimeChanged_ReportsInvalidSignature() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision moved = new StoredDecision(signed.getAuthorizerKey(), signed.getSignature(),
                DECIDED_AT.plus(ONE_MILLISECOND));

        assertEquals(OrderTampering.AUTHORIZER_SIGNATURE_INVALID, tamperingOf(approved, Optional.of(moved)));
    }

    @Test
    public void requireSigned_ShortSignature_ReportsInvalidSignature() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision shortened = new StoredDecision(Optional.of(authorizerKey()), SHORT_SIGNATURE, DECIDED_AT);

        assertEquals(OrderTampering.AUTHORIZER_SIGNATURE_INVALID, tamperingOf(approved, Optional.of(shortened)));
    }

    @Test
    public void requireSigned_MissingAuthorizerKey_ReportsKeyUnavailable() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision keyless = new StoredDecision(Optional.empty(), signed.getSignature(), DECIDED_AT);

        assertEquals(OrderTampering.AUTHORIZER_KEY_UNAVAILABLE, tamperingOf(approved, Optional.of(keyless)));
    }

    @Test
    public void requireSigned_UnreadableAuthorizerKey_ReportsKeyUnavailable() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision broken = new StoredDecision(Optional.of(NOT_A_KEY), signed.getSignature(), DECIDED_AT);

        assertEquals(OrderTampering.AUTHORIZER_KEY_UNAVAILABLE, tamperingOf(approved, Optional.of(broken)));
    }

    private OrderTampering tamperingOf(OpenedOrder order, Optional<StoredDecision> decision) {
        return assertThrows(OrderTamperedException.class, () -> check.requireSigned(order, decision))
                .getTampering();
    }

    private static OpenedOrder withStatus(OrderStatus status) throws Exception {
        OpenedOrder pending = TestOrders.opened();

        return new OpenedOrder(pending.getOrder(), pending.getRequester(), status, pending.getSignature(),
                pending.getRequesterKey());
    }

    private static Optional<StoredDecision> decisionSigned(Decision decision, Instant decidedAt) throws Exception {
        byte[] signature = TestDeciders.signatureOf(decision, OrderTimestamp.at(decidedAt).getValue());

        return Optional.of(new StoredDecision(Optional.of(authorizerKey()), signature, decidedAt));
    }

    private static byte[] authorizerKey() throws Exception {
        return TestDecisions.authorizerKeys().getPublic().getEncoded();
    }
}
