package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.Collections;
import java.util.Optional;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.domain.Username;
import mx.uv.fei.securevault.core.security.PasswordHasher;
import mx.uv.fei.securevault.core.security.TestHashers;
import mx.uv.fei.securevault.core.security.TestTotp;
import mx.uv.fei.securevault.core.session.SessionToken;
import mx.uv.fei.securevault.core.session.TestSessions;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import mx.uv.fei.securevault.core.user.UnavailableCredentialStore;
import mx.uv.fei.securevault.core.user.LoginService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class LoginHandlerTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final RequestContext CONTEXT = new RequestContext("192.168.10.20");
    private static final String WRONG_PASSWORD = "Operador1#2025";
    private static final String UNKNOWN_USER = "nadie";
    private static final String UPPERCASE_USER = "Operador1";
    private static final int NUMERIC_PASSWORD = 1234;
    private static final String TRACE_ID = "0A1B2C3D";
    private static final String FIVE_DIGIT_CODE = "12345";
    private static final int NUMERIC_CODE = 123456;
    private static final long TEN_MINUTES_SECONDS = 600L;

    private InMemoryCredentialStore store;
    private RecordingAuditTrail trail;
    private LoginHandler handler;

    @BeforeEach
    public void createHandler() throws Exception {
        store = new InMemoryCredentialStore();
        trail = new RecordingAuditTrail();
        handler = handlerWith(TestHashers.standard(), trail);
    }

    @Test
    public void handle_RightPassword_ReturnsRole() throws Exception {
        JsonObject payload = handler.handle(request(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD), CONTEXT);

        assertEquals(Role.OPERATOR.getDatabaseValue(), payload.get(LoginHandler.ROLE_FIELD).getAsString());
    }

    @Test
    public void handle_RightPassword_ReturnsTokenOfThatUser() throws Exception {
        JsonObject payload = handler.handle(request(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD), CONTEXT);

        assertEquals(Username.of(InMemoryCredentialStore.ACTIVE_USER),
                codec().read(SessionToken.parse(payload.get(SessionGate.TOKEN_FIELD).getAsString())).getUsername());
    }

    @Test
    public void handle_RightPassword_ReturnsTokenExpiry() throws Exception {
        JsonObject payload = handler.handle(request(InMemoryCredentialStore.ACTIVE_USER,
                InMemoryCredentialStore.PASSWORD), CONTEXT);

        assertEquals(NOW.plus(TokenCodec.LIFETIME).getEpochSecond(),
                payload.get(LoginHandler.EXPIRES_AT_FIELD).getAsLong());
    }

    @Test
    public void handle_RightPassword_RecordsSuccess() throws Exception {
        handler.handle(request(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD), CONTEXT);

        assertEquals(Collections.singletonList(Username.of(InMemoryCredentialStore.ACTIVE_USER)),
                trail.getSuccessfulLogins());
    }

    @Test
    public void handle_AcceptedRequest_RemovesPasswordField() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);

        handler.handle(request, CONTEXT);

        assertFalse(request.has(LoginHandler.PASSWORD_FIELD));
    }

    @Test
    public void handle_WrongPassword_ReturnsAuthenticationCategory() {
        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD), CONTEXT));

        assertEquals(ErrorCategory.AUTHENTICATION, rejection.getCategory());
    }

    @Test
    public void handle_UnknownUser_HidesUsernameFromAudit() throws Exception {
        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request(UNKNOWN_USER, InMemoryCredentialStore.PASSWORD), CONTEXT));

        assertEquals(Optional.empty(), recordedFailure(rejection).getKnownUsername());
    }

    @Test
    public void handle_WrongPassword_KeepsKnownUsernameForAudit() throws Exception {
        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD), CONTEXT));

        assertEquals(Optional.of(Username.of(InMemoryCredentialStore.ACTIVE_USER)),
                recordedFailure(rejection).getKnownUsername());
    }

    @Test
    public void handle_UppercaseUsername_ReturnsMalformedRequest() throws Exception {
        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request(UPPERCASE_USER, InMemoryCredentialStore.PASSWORD), CONTEXT));

        assertEquals(LoginFailureReason.MALFORMED_REQUEST, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_NumericPassword_ReturnsMalformedRequest() throws Exception {
        JsonObject request = new JsonObject();
        request.addProperty(LoginHandler.USERNAME_FIELD, InMemoryCredentialStore.ACTIVE_USER);
        request.addProperty(LoginHandler.PASSWORD_FIELD, NUMERIC_PASSWORD);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.MALFORMED_REQUEST, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_MissingPassword_ReturnsMalformedRequest() throws Exception {
        JsonObject request = new JsonObject();
        request.addProperty(LoginHandler.USERNAME_FIELD, InMemoryCredentialStore.ACTIVE_USER);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.MALFORMED_REQUEST, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_SaturatedHasher_ReturnsInternalCategory() throws Exception {
        LoginHandler saturated = handlerWith(TestHashers.saturated(), trail);

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> saturated.handle(request(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD), CONTEXT));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    @Test
    public void handle_SuccessNotAudited_ReturnsInternalCategory() throws Exception {
        LoginHandler unaudited = handlerWith(TestHashers.standard(), new FailingAuditTrail());

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> unaudited.handle(request(InMemoryCredentialStore.ACTIVE_USER,
                        InMemoryCredentialStore.PASSWORD), CONTEXT));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    @Test
    public void handle_StoreUnavailable_ReturnsInternalCategory() {
        LoginHandler broken = new LoginHandler(new LoginService(new UnavailableCredentialStore(),
                TestHashers.standard(), TestTotp.secondFactor(), new MutableClock(NOW)), codec(), trail);

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> broken.handle(request(InMemoryCredentialStore.ACTIVE_USER, WRONG_PASSWORD), CONTEXT));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    private LoginHandler handlerWith(PasswordHasher hasher, AuditTrail audit) {
        return new LoginHandler(new LoginService(store, hasher, TestTotp.secondFactor(), new MutableClock(NOW)),
                codec(), audit);
    }

    private static TokenCodec codec() {
        return TestSessions.codec(new MutableClock(NOW));
    }

    private LoginFailure recordedFailure(LoginRejectedException rejection) throws AuditFailureException {
        RecordingAuditTrail recorder = new RecordingAuditTrail();
        rejection.recordIn(recorder, CONTEXT.getSourceIp(), TRACE_ID);

        return recorder.getFailedLogins().get(0);
    }

    @Test
    public void handle_MissingTotpCode_ReturnsMalformedRequest() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);
        request.remove(LoginHandler.TOTP_CODE_FIELD);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.MALFORMED_REQUEST, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_FiveDigitTotpCode_ReturnsMalformedRequest() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);
        request.addProperty(LoginHandler.TOTP_CODE_FIELD, FIVE_DIGIT_CODE);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.MALFORMED_REQUEST, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_NumericTotpCode_ReturnsMalformedRequest() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);
        request.addProperty(LoginHandler.TOTP_CODE_FIELD, NUMERIC_CODE);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.MALFORMED_REQUEST, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_WrongTotpCode_ReturnsBadTotpForAudit() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.ACTIVE_USER, InMemoryCredentialStore.PASSWORD);
        request.addProperty(LoginHandler.TOTP_CODE_FIELD, TestTotp.codeAt(NOW.plusSeconds(TEN_MINUTES_SECONDS)));

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.BAD_TOTP, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_CopiedTotpSecret_ReturnsUnreadableSecretForAudit() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.USER_WITH_COPIED_SECRET,
                InMemoryCredentialStore.PASSWORD);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(LoginFailureReason.UNREADABLE_TOTP_SECRET, recordedFailure(rejection).getReason());
    }

    @Test
    public void handle_CopiedTotpSecret_RejectsAsAuthentication() throws Exception {
        JsonObject request = request(InMemoryCredentialStore.USER_WITH_COPIED_SECRET,
                InMemoryCredentialStore.PASSWORD);

        LoginRejectedException rejection = assertThrows(LoginRejectedException.class,
                () -> handler.handle(request, CONTEXT));

        assertEquals(ErrorCategory.AUTHENTICATION, rejection.getCategory());
    }

    private JsonObject request(String username, String password) throws Exception {
        JsonObject request = new JsonObject();
        request.addProperty(LoginHandler.USERNAME_FIELD, username);
        request.addProperty(LoginHandler.PASSWORD_FIELD, password);
        request.addProperty(LoginHandler.TOTP_CODE_FIELD, TestTotp.codeAt(NOW));

        return request;
    }
}
