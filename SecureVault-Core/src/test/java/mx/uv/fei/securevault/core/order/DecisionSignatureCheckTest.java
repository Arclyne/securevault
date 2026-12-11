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
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import org.junit.jupiter.api.Test;


public class DecisionSignatureCheckTest {

    private static final Instant DECIDED_AT = OrderTimestamp.of(TestDecisions.DECIDED_AT).getInstant();
    private static final Duration ONE_MILLISECOND = Duration.ofMillis(1);
    private static final byte[] NOT_A_KEY = {1, 2, 3};
    private static final byte[] SHORT_SIGNATURE = {1, 2, 3};
    private static final String AUTHORIZER = "autorizador1";
    private static final Instant ANCIENT_DECISION = Instant.parse("0999-01-01T00:00:00Z");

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
        StoredDecision moved = new StoredDecision(signed.getAuthorizer(), signed.getSignature(),
                Optional.of(DECIDED_AT.plus(ONE_MILLISECOND)));

        assertEquals(OrderTampering.AUTHORIZER_SIGNATURE_INVALID, tamperingOf(approved, Optional.of(moved)));
    }

    @Test
    public void requireSigned_ShortSignature_ReportsInvalidSignature() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision shortened = new StoredDecision(authorizer(Optional.of(authorizerKey())),
                Optional.of(SHORT_SIGNATURE), Optional.of(DECIDED_AT));

        assertEquals(OrderTampering.AUTHORIZER_SIGNATURE_INVALID, tamperingOf(approved, Optional.of(shortened)));
    }

    @Test
    public void requireSigned_MissingAuthorizerKey_ReportsKeyUnavailable() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision keyless = new StoredDecision(authorizer(Optional.empty()), signed.getSignature(),
                signed.getDecidedAt());

        assertEquals(OrderTampering.AUTHORIZER_KEY_UNAVAILABLE, tamperingOf(approved, Optional.of(keyless)));
    }

    @Test
    public void requireSigned_UnreadableAuthorizerKey_ReportsKeyUnavailable() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision broken = new StoredDecision(authorizer(Optional.of(NOT_A_KEY)), signed.getSignature(),
                signed.getDecidedAt());

        assertEquals(OrderTampering.AUTHORIZER_KEY_UNAVAILABLE, tamperingOf(approved, Optional.of(broken)));
    }

    @Test
    public void requireSigned_DeciderIsOperator_ReportsAuthorizerNotAllowed() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision byOperator = new StoredDecision(new StoredAuthorizer(Optional.of(AUTHORIZER),
                Optional.of(Role.OPERATOR.getDatabaseValue()), Optional.of(authorizerKey())), signed.getSignature(),
                signed.getDecidedAt());

        assertEquals(OrderTampering.AUTHORIZER_NOT_ALLOWED, tamperingOf(approved, Optional.of(byOperator)));
    }

    @Test
    public void requireSigned_DeciderIsRequester_ReportsAuthorizerNotAllowed() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision bySelf = new StoredDecision(new StoredAuthorizer(Optional.of(TestOrders.REQUESTER),
                Optional.of(Role.AUTHORIZER.getDatabaseValue()), Optional.of(authorizerKey())),
                signed.getSignature(), signed.getDecidedAt());

        assertEquals(OrderTampering.AUTHORIZER_NOT_ALLOWED, tamperingOf(approved, Optional.of(bySelf)));
    }

    @Test
    public void requireSigned_MissingDecisionTime_ReportsDecisionMissing() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision undated = new StoredDecision(signed.getAuthorizer(), signed.getSignature(), Optional.empty());

        assertEquals(OrderTampering.DECISION_MISSING, tamperingOf(approved, Optional.of(undated)));
    }

    @Test
    public void requireSigned_MissingSignature_ReportsDecisionMissing() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision unsigned = new StoredDecision(signed.getAuthorizer(), Optional.empty(), signed.getDecidedAt());

        assertEquals(OrderTampering.DECISION_MISSING, tamperingOf(approved, Optional.of(unsigned)));
    }

    @Test
    public void requireSigned_DecisionYearOutOfRange_ReportsInvalidValue() throws Exception {
        OpenedOrder approved = withStatus(OrderStatus.APPROVED);
        StoredDecision signed = decisionSigned(Decision.APPROVE, DECIDED_AT).get();
        StoredDecision ancient = new StoredDecision(signed.getAuthorizer(), signed.getSignature(),
                Optional.of(ANCIENT_DECISION));

        assertEquals(OrderTampering.INVALID_VALUE, tamperingOf(approved, Optional.of(ancient)));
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

        return Optional.of(new StoredDecision(authorizer(Optional.of(authorizerKey())), Optional.of(signature),
                Optional.of(decidedAt)));
    }

    private static StoredAuthorizer authorizer(Optional<byte[]> key) {
        return new StoredAuthorizer(Optional.of(AUTHORIZER), Optional.of(Role.AUTHORIZER.getDatabaseValue()), key);
    }

    private static byte[] authorizerKey() throws Exception {
        return TestDecisions.authorizerKeys().getPublic().getEncoded();
    }
}
