package mx.uv.fei.securevault.core.order;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.Connection;
import java.util.Optional;

import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.TestDocuments;
import mx.uv.fei.securevault.core.security.FieldCipher;
import mx.uv.fei.securevault.core.security.SignatureVerifier;
import mx.uv.fei.securevault.core.security.TestRsaKeys;
import mx.uv.fei.securevault.core.security.TestSecretKeys;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class DecisionInspectionTest {

    private static final Connection NO_CONNECTION = null;
    private static final String OTHER_FOLIO = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    private static final boolean ACTIVE = true;
    private static final boolean INACTIVE = false;
    private static final String OTHER_DECIDED_AT = "2026-12-11T17:05:00.124Z";
    private static final boolean REVOKED = true;
    private static final boolean NOT_REVOKED = false;
    private static final String TAMPERED_STATUS = "pendiente";

    private final SessionClaims authorizer = TestDecisions.authorizer();
    private InMemoryOrderLookup lookup;
    private OpenedOrder opened;

    @BeforeEach
    public void storeFixedVector() throws Exception {
        lookup = new InMemoryOrderLookup();
        lookup.addOrder(StoredOrderBuilder.fixedVector().build());
        opened = TestOrders.opened();
    }

    @Test
    public void inspect_ValidApproval_ReturnsOrder() throws Exception {
        OpenedOrder order = inspection(TestDecisions.accountOf(authorizer)).inspect(NO_CONNECTION,
                TestDecisions.signed(opened, Decision.APPROVE), authorizer);

        assertEquals(TestOrders.FOLIO, order.getOrder().getFolio().getValue());
    }

    @Test
    public void inspect_ValidRejection_ReturnsPendingOrder() throws Exception {
        OpenedOrder order = inspection(TestDecisions.accountOf(authorizer)).inspect(NO_CONNECTION,
                TestDecisions.signed(opened, Decision.REJECT), authorizer);

        assertEquals(OrderStatus.PENDING, order.getStatus());
    }

    @Test
    public void inspect_UnknownFolio_RefusesNotFound() throws Exception {
        lookup = new InMemoryOrderLookup();

        assertEquals(Optional.of(OrderRefusal.ORDER_NOT_FOUND), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), TestDecisions.accountOf(authorizer), authorizer));
    }

    @Test
    public void inspect_ApprovedOrder_RefusesNotPending() throws Exception {
        lookup.addOrder(StoredOrderBuilder.fixedVector().withStatus(OrderStatus.APPROVED).build());

        assertEquals(Optional.of(OrderRefusal.ORDER_NOT_PENDING), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), TestDecisions.accountOf(authorizer), authorizer));
    }

    @Test
    public void inspect_OwnOrder_RefusesSelfDecision() throws Exception {
        SessionClaims requester = TestDecisions.requesterActingAsAuthorizer();

        assertEquals(Optional.of(OrderRefusal.SELF_DECISION), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), TestDecisions.accountOf(requester), requester));
    }

    @Test
    public void inspect_SignatureOfOppositeDecision_RefusesSignature() throws Exception {
        SignedDecision forged = TestDecisions.signedFor(opened, TestDecisions.terms(Decision.REJECT),
                TestDecisions.terms(Decision.APPROVE));

        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE), refusalOf(forged,
                TestDecisions.accountOf(authorizer), authorizer));
    }

    @Test
    public void inspect_SignatureOfOtherOrder_RefusesSignature() throws Exception {
        OpenedOrder other = new OpenedOrder(TestOrders.withFolio(OTHER_FOLIO, TestDocuments.pdf()),
                opened.getRequester(), OrderStatus.PENDING, opened.getSignature(),
                opened.getRequesterKey());
        SignedDecision forged = TestDecisions.signedFor(other, TestDecisions.terms(Decision.APPROVE),
                TestDecisions.terms(Decision.APPROVE));

        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE), refusalOf(forged,
                TestDecisions.accountOf(authorizer), authorizer));
    }

    @Test
    public void inspect_KeyOfOtherUser_RefusesSignature() throws Exception {
        Optional<SignerAccount> account = Optional.of(new SignerAccount(authorizer.getUsername().getValue(),
                Role.AUTHORIZER, ACTIVE, NOT_REVOKED, Optional.of(TestRsaKeys.requester().getPublic().getEncoded())));

        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), account, authorizer));
    }

    @Test
    public void inspect_RevokedSession_RefusesRevokedSession() throws Exception {
        Optional<SignerAccount> account = Optional.of(new SignerAccount(authorizer.getUsername().getValue(),
                Role.AUTHORIZER, ACTIVE, REVOKED, Optional.of(TestDecisions.authorizerKeys().getPublic()
                .getEncoded())));

        assertEquals(Optional.of(OrderRefusal.SESSION_REVOKED), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), account, authorizer));
    }

    @Test
    public void inspect_OperatorSession_RefusesNotAuthorizer() throws Exception {
        SessionClaims operator = TestSessions.operatorClaims(TestDecisions.ISSUED_AT);

        assertEquals(Optional.of(OrderRefusal.NOT_AUTHORIZER), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), TestDecisions.accountOf(operator), operator));
    }

    @Test
    public void inspect_InactiveAccount_RefusesChangedAccount() throws Exception {
        Optional<SignerAccount> account = Optional.of(new SignerAccount(authorizer.getUsername().getValue(),
                Role.AUTHORIZER, INACTIVE, NOT_REVOKED, Optional.of(TestDecisions.authorizerKeys().getPublic()
                .getEncoded())));

        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), account, authorizer));
    }

    @Test
    public void inspect_SignatureOfOtherDecisionTime_RefusesSignature() throws Exception {
        DecisionTerms otherTime = new DecisionTerms(Decision.APPROVE, OrderTimestamp.of(OTHER_DECIDED_AT));
        SignedDecision forged = TestDecisions.signedFor(opened, otherTime, TestDecisions.terms(Decision.APPROVE));

        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE), refusalOf(forged,
                TestDecisions.accountOf(authorizer), authorizer));
    }

    @Test
    public void inspect_RequesterSignatureAsDecision_RefusesSignature() throws Exception {
        SignedDecision forged = new SignedDecision(Folio.of(TestOrders.FOLIO), TestDecisions.terms(Decision.APPROVE),
                TestOrders.fixedSignature());

        assertEquals(Optional.of(OrderRefusal.INVALID_SIGNATURE), refusalOf(forged,
                TestDecisions.accountOf(authorizer), authorizer));
    }

    @Test
    public void inspect_MissingAccount_RefusesChangedAccount() throws Exception {
        assertEquals(Optional.of(OrderRefusal.ACCOUNT_CHANGED), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), Optional.empty(), authorizer));
    }

    @Test
    public void inspect_AccountWithoutKey_RefusesUnavailableKey() throws Exception {
        Optional<SignerAccount> account = Optional.of(new SignerAccount(authorizer.getUsername().getValue(),
                Role.AUTHORIZER, ACTIVE, NOT_REVOKED, Optional.empty()));

        assertEquals(Optional.of(OrderRefusal.PUBLIC_KEY_UNAVAILABLE), refusalOf(TestDecisions.signed(opened,
                Decision.APPROVE), account, authorizer));
    }

    @Test
    public void inspect_TamperedOrder_ThrowsTampering() throws Exception {
        lookup.addOrder(StoredOrderBuilder.fixedVector().withStatusValue(TAMPERED_STATUS).build());
        DecisionInspection inspection = inspection(TestDecisions.accountOf(authorizer));
        SignedDecision decision = TestDecisions.signed(opened, Decision.APPROVE);

        assertThrows(OrderTamperedException.class, () -> inspection.inspect(NO_CONNECTION, decision, authorizer));
    }

    private DecisionInspection inspection(Optional<SignerAccount> account) {
        return new DecisionInspection(new InMemoryOrderStore(account), lookup,
                new OrderOpener(new FieldCipher(TestSecretKeys.dataKey()), new SignatureVerifier()),
                new SignatureVerifier());
    }

    private Optional<OrderRefusal> refusalOf(SignedDecision decision, Optional<SignerAccount> account,
                                             SessionClaims session) throws Exception {
        Optional<OrderRefusal> refusal = Optional.empty();
        try {
            inspection(account).inspect(NO_CONNECTION, decision, session);
        } catch (OrderRefusedException e) {
            refusal = Optional.of(e.getRefusal());
        }

        return refusal;
    }
}
