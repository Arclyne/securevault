package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Decision;
import mx.uv.fei.securevault.core.domain.Folio;
import mx.uv.fei.securevault.core.domain.OrderStatus;
import mx.uv.fei.securevault.core.domain.OrderTimestamp;
import mx.uv.fei.securevault.core.order.TestDeciders;
import mx.uv.fei.securevault.core.order.TestDecisions;
import mx.uv.fei.securevault.core.order.TestOrders;
import mx.uv.fei.securevault.core.security.TestTotp;
import mx.uv.fei.securevault.core.session.InMemoryRevocationStore;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import mx.uv.fei.securevault.core.user.TotpConfirmation;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class DecideOrderHandlerTest {

    private static final Instant DECIDED_AT = OrderTimestamp.of(TestDecisions.DECIDED_AT).getInstant();
    private static final String SOURCE_IP = "192.168.10.30";
    private static final Duration JUST_OUTSIDE_WINDOW = DecideOrderHandler.MAX_DECISION_SKEW.plusMillis(1);
    private static final Duration TEN_MINUTES = Duration.ofMinutes(10);
    private static final String UNKNOWN_FOLIO = "7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private static final String UNKNOWN_DECISION = "PENDIENTE";
    private static final String TAMPERED_STATUS = "pendiente";
    private static final String BAD_TOTP_REASON = "BAD_TOTP";
    private static final String NOT_PENDING_REASON = "ORDER_NOT_PENDING";
    private static final int NO_TOTP_STEPS = 0;
    private static final int ONE_DECISION = 1;
    private static final int ONE_TOTP_STEP = 1;

    private MutableClock clock;
    private RecordingAuditTrail trail;
    private InMemoryCredentialStore credentials;
    private InMemoryRevocationStore revocations;
    private SessionClaims authorizer;
    private TestDeciders deciders;
    private RequestContext context;
    private JsonObject request;

    @BeforeEach
    public void createHandler() throws Exception {
        clock = new MutableClock(DECIDED_AT);
        trail = new RecordingAuditTrail();
        credentials = new InMemoryCredentialStore();
        revocations = new InMemoryRevocationStore();
        authorizer = TestDecisions.authorizer();
        deciders = TestDeciders.forAuthorizer(authorizer);
        context = new RequestContext(SOURCE_IP, authorizer);
        request = requestFor(Decision.APPROVE, TestDecisions.DECIDED_AT, currentCode());
    }

    @Test
    public void handle_ValidApproval_ReturnsApprovedStatus() throws Exception {
        assertEquals(OrderStatus.APPROVED.getDatabaseValue(),
                handler().handle(request, context).get(GetOrderHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_ValidApproval_ReturnsDecidedMessage() throws Exception {
        assertEquals(DecideOrderHandler.ORDER_DECIDED_MESSAGE,
                handler().handle(request, context).get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_ValidRejection_ReturnsRejectedStatus() throws Exception {
        JsonObject rejection = requestFor(Decision.REJECT, TestDecisions.DECIDED_AT, currentCode());

        assertEquals(OrderStatus.REJECTED.getDatabaseValue(),
                handler().handle(rejection, context).get(GetOrderHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_ValidApproval_RecordsDecisionInAuditTrail() throws Exception {
        handler().handle(request, context);

        assertEquals(Collections.singletonList(Folio.of(TestOrders.FOLIO)), trail.getDecidedOrders());
    }

    @Test
    public void handle_ValidApproval_StoresDecision() throws Exception {
        handler().handle(request, context);

        assertEquals(ONE_DECISION, deciders.getRecordedDecisions().size());
    }

    @Test
    public void handle_DecisionTooOld_RejectsOutOfWindow() throws Exception {
        clock.setInstant(DECIDED_AT.plus(JUST_OUTSIDE_WINDOW));

        assertEquals(DecideOrderHandler.OUT_OF_WINDOW_REASON, decisionRejectionOf(request).getReason());
    }

    @Test
    public void handle_DecisionFromTheFuture_RejectsOutOfWindow() throws Exception {
        clock.setInstant(DECIDED_AT.minus(JUST_OUTSIDE_WINDOW));

        assertEquals(DecideOrderHandler.OUT_OF_WINDOW_REASON, decisionRejectionOf(request).getReason());
    }

    @Test
    public void handle_DecisionAtWindowEdge_IsAccepted() throws Exception {
        clock.setInstant(DECIDED_AT.plus(DecideOrderHandler.MAX_DECISION_SKEW));
        JsonObject edge = requestFor(Decision.APPROVE, TestDecisions.DECIDED_AT, currentCode());

        assertEquals(OrderStatus.APPROVED.getDatabaseValue(),
                handler().handle(edge, context).get(GetOrderHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_DecisionAtFutureWindowEdge_IsAccepted() throws Exception {
        clock.setInstant(DECIDED_AT.minus(DecideOrderHandler.MAX_DECISION_SKEW));
        JsonObject edge = requestFor(Decision.APPROVE, TestDecisions.DECIDED_AT, currentCode());

        assertEquals(OrderStatus.APPROVED.getDatabaseValue(),
                handler().handle(edge, context).get(GetOrderHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_DecisionOutOfWindow_LeavesTotpCodeUnused() throws Exception {
        clock.setInstant(DECIDED_AT.plus(JUST_OUTSIDE_WINDOW));
        attempt(request);

        assertEquals(NO_TOTP_STEPS, credentials.getTotpStepRequests());
    }

    @Test
    public void handle_DecisionOutOfWindow_StoresNothing() throws Exception {
        clock.setInstant(DECIDED_AT.plus(JUST_OUTSIDE_WINDOW));
        attempt(request);

        assertEquals(Collections.emptyList(), deciders.getRecordedDecisions());
    }

    @Test
    public void handle_ValidApproval_ReturnsFolio() throws Exception {
        assertEquals(TestOrders.FOLIO,
                handler().handle(request, context).get(CreateOrderParser.FOLIO_FIELD).getAsString());
    }

    @Test
    public void handle_ValidApproval_ReturnsDecidedAt() throws Exception {
        assertEquals(TestDecisions.DECIDED_AT,
                handler().handle(request, context).get(DecideOrderParser.DECIDED_AT_FIELD).getAsString());
    }

    @Test
    public void handle_UnavailableDatabase_RejectsReviewFailed() throws Exception {
        deciders.breakDatabase();

        assertEquals(DecideOrderHandler.REVIEW_FAILED_REASON, decisionRejectionOf(request).getReason());
    }

    @Test
    public void handle_UnavailableDatabase_LeavesTotpCodeUnused() throws Exception {
        deciders.breakDatabase();
        attempt(request);

        assertEquals(NO_TOTP_STEPS, credentials.getTotpStepRequests());
    }

    @Test
    public void handle_UnknownDecision_RejectsAsInvalidInput() throws Exception {
        request.addProperty(DecideOrderParser.DECISION_FIELD, UNKNOWN_DECISION);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void handle_MissingTotpCode_RejectsAsInvalidInput() throws Exception {
        request.remove(DecideOrderParser.TOTP_CODE_FIELD);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void handle_WrongTotpCode_RejectsBadTotp() throws Exception {
        JsonObject wrongCode = requestFor(Decision.APPROVE, TestDecisions.DECIDED_AT, laterCode());

        assertEquals(BAD_TOTP_REASON, decisionRejectionOf(wrongCode).getReason());
    }

    @Test
    public void handle_WrongTotpCode_RejectsAsAuthentication() throws Exception {
        JsonObject wrongCode = requestFor(Decision.APPROVE, TestDecisions.DECIDED_AT, laterCode());

        assertEquals(ErrorCategory.AUTHENTICATION, categoryOf(wrongCode));
    }

    @Test
    public void handle_WrongTotpCode_StoresNothing() throws Exception {
        JsonObject wrongCode = requestFor(Decision.APPROVE, TestDecisions.DECIDED_AT, laterCode());
        attempt(wrongCode);

        assertEquals(Collections.emptyList(), deciders.getRecordedDecisions());
    }

    @Test
    public void handle_SignatureOfOppositeDecision_RejectsAsIntegrity() throws Exception {
        request.addProperty(DecideOrderParser.DECISION_FIELD, Decision.REJECT.getProtocolValue());

        assertEquals(ErrorCategory.INTEGRITY, categoryOf(request));
    }

    @Test
    public void handle_InvalidSignature_LeavesTotpCodeUnused() throws Exception {
        request.addProperty(DecideOrderParser.DECISION_FIELD, Decision.REJECT.getProtocolValue());
        attempt(request);

        assertEquals(NO_TOTP_STEPS, credentials.getTotpStepRequests());
    }

    @Test
    public void handle_OwnOrder_RejectsAsPermission() throws Exception {
        SessionClaims requester = TestDecisions.requesterActingAsAuthorizer();
        deciders = TestDeciders.forAuthorizer(requester);
        context = new RequestContext(SOURCE_IP, requester);

        assertEquals(ErrorCategory.PERMISSION, categoryOf(request));
    }

    @Test
    public void handle_UnknownFolio_RejectsAsInvalidInput() throws Exception {
        request.addProperty(CreateOrderParser.FOLIO_FIELD, UNKNOWN_FOLIO);

        assertEquals(ErrorCategory.INVALID_INPUT, categoryOf(request));
    }

    @Test
    public void handle_DecidedOrder_RejectsNotPending() throws Exception {
        deciders.replaceWithStatus(OrderStatus.REJECTED);

        assertEquals(NOT_PENDING_REASON, decisionRejectionOf(request).getReason());
    }

    @Test
    public void handle_DecidedBetweenReviewAndWrite_RejectsNotPending() throws Exception {
        deciders.refuseDecisions();

        assertEquals(NOT_PENDING_REASON, decisionRejectionOf(request).getReason());
    }

    @Test
    public void handle_TamperedOrder_ThrowsTamperedOrder() throws Exception {
        deciders.tamperStatus(TAMPERED_STATUS);
        DecideOrderHandler target = handler();

        assertThrows(TamperedOrderException.class, () -> target.handle(request, context));
    }

    @Test
    public void handle_MissingAccount_RejectsSession() throws Exception {
        deciders = TestDeciders.withoutAccount();
        DecideOrderHandler target = handler();

        assertThrows(SessionRejectedException.class, () -> target.handle(request, context));
    }

    @Test
    public void handle_LockedAccount_RevokesSession() throws Exception {
        credentials.lockUntil(InMemoryCredentialStore.AUTHORIZER, DECIDED_AT.plus(TEN_MINUTES));
        attempt(request);

        assertTrue(revocations.isRevoked(authorizer.getTokenId()));
    }

    @Test
    public void handle_FailingAuditTrail_RejectsStorageFailed() throws Exception {
        DecideOrderHandler target = new DecideOrderHandler(clock, deciders.getDecider(), confirmationStep(),
                new FailingAuditTrail());

        assertEquals(DecideOrderHandler.STORAGE_FAILED_REASON, rejectionWith(target, request).getReason());
    }

    @Test
    public void handle_FailingAuditTrail_RejectsAsInternal() throws Exception {
        DecideOrderHandler target = new DecideOrderHandler(clock, deciders.getDecider(), confirmationStep(),
                new FailingAuditTrail());

        assertEquals(ErrorCategory.INTERNAL, categoryWith(target, request));
    }

    @Test
    public void handle_FailingAuditTrail_SpendsTotpCode() throws Exception {
        DecideOrderHandler target = new DecideOrderHandler(clock, deciders.getDecider(), confirmationStep(),
                new FailingAuditTrail());
        categoryWith(target, request);

        assertEquals(ONE_TOTP_STEP, credentials.getTotpStepRequests());
    }

    private DecideOrderHandler handler() {
        return new DecideOrderHandler(clock, deciders.getDecider(), confirmationStep(), trail);
    }

    private DecisionConfirmationStep confirmationStep() {
        return new DecisionConfirmationStep(new TotpConfirmation(credentials, TestTotp.secondFactor(), clock),
                revocations);
    }

    private JsonObject requestFor(Decision decision, String decidedAt, String totpCode) throws Exception {
        JsonObject built = new JsonObject();
        built.addProperty(CreateOrderParser.FOLIO_FIELD, TestOrders.FOLIO);
        built.addProperty(DecideOrderParser.DECISION_FIELD, decision.getProtocolValue());
        built.addProperty(DecideOrderParser.DECIDED_AT_FIELD, decidedAt);
        built.addProperty(DecideOrderParser.TOTP_CODE_FIELD, totpCode);
        built.addProperty(DecideOrderParser.SIGNATURE_FIELD,
                Base64.getEncoder().encodeToString(TestDeciders.signatureOf(decision, decidedAt)));

        return built;
    }

    private String currentCode() throws Exception {
        return TestTotp.codeAt(clock.instant());
    }

    private String laterCode() throws Exception {
        return TestTotp.codeAt(clock.instant().plus(TEN_MINUTES));
    }

    private ErrorCategory categoryOf(JsonObject target) {
        return categoryWith(handler(), target);
    }

    private ErrorCategory categoryWith(DecideOrderHandler built, JsonObject target) {
        return assertThrows(RequestRejectedException.class, () -> built.handle(target, context)).getCategory();
    }

    private DecisionRejection decisionRejectionOf(JsonObject target) {
        return rejectionWith(handler(), target);
    }

    private DecisionRejection rejectionWith(DecideOrderHandler built, JsonObject target) {
        return assertThrows(DecisionRejectedException.class, () -> built.handle(target, context)).getRejection();
    }

    private void attempt(JsonObject target) {
        categoryOf(target);
    }
}
