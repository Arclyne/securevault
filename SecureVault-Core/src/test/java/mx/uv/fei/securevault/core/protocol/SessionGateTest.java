package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.domain.Role;
import mx.uv.fei.securevault.core.session.InMemoryRevocationStore;
import mx.uv.fei.securevault.core.session.IssuedToken;
import mx.uv.fei.securevault.core.session.SessionAuthenticator;
import mx.uv.fei.securevault.core.session.SessionProblem;
import mx.uv.fei.securevault.core.session.SessionToken;
import mx.uv.fei.securevault.core.session.TestSessions;
import mx.uv.fei.securevault.core.session.TokenCodec;
import mx.uv.fei.securevault.core.user.InMemoryCredentialStore;
import mx.uv.fei.securevault.core.user.UnavailableCredentialStore;
import mx.uv.fei.securevault.core.user.UnreadableRoleCredentialStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class SessionGateTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final String SOURCE_IP = "192.168.10.20";
    private static final int NUMERIC_TOKEN = 12345;
    private static final String TWO_PART_TOKEN = "aGVhZA.cGF5bG9hZA";
    private static final String CHANGED_CHARACTER = "A";
    private static final String OTHER_CHARACTER = "B";

    private InMemoryRevocationStore revocations;
    private TokenCodec codec;
    private SessionGate gate;
    private IssuedToken token;

    @BeforeEach
    public void createGate() throws Exception {
        revocations = new InMemoryRevocationStore();
        codec = TestSessions.codec(new MutableClock(NOW));
        gate = new SessionGate(new SessionAuthenticator(codec, revocations, new InMemoryCredentialStore()));
        token = codec.issue(TestSessions.OPERATOR);
    }

    @Test
    public void admit_OpenAccess_LeavesContextWithoutSession() throws Exception {
        RequestContext context = gate.admit(requestWithout(), Access.open(), SOURCE_IP);

        assertFalse(context.getSession().isPresent());
    }

    @Test
    public void admit_ValidToken_PutsUserInContext() throws Exception {
        RequestContext context = gate.admit(requestWith(tokenValue()), Access.anyRole(), SOURCE_IP);

        assertEquals(TestSessions.OPERATOR.getUsername(), context.getSession().get().getUsername());
    }

    @Test
    public void admit_ValidToken_KeepsSourceIp() throws Exception {
        RequestContext context = gate.admit(requestWith(tokenValue()), Access.anyRole(), SOURCE_IP);

        assertEquals(SOURCE_IP, context.getSourceIp());
    }

    @Test
    public void admit_MissingToken_ThrowsMissing() {
        assertEquals(SessionProblem.MISSING, problemOf(requestWithout()));
    }

    @Test
    public void admit_NumericToken_ThrowsMissing() {
        JsonObject content = new JsonObject();
        content.addProperty(SessionGate.TOKEN_FIELD, NUMERIC_TOKEN);

        assertEquals(SessionProblem.MISSING, problemOf(new ActionRequest(Action.LOGOUT, content)));
    }

    @Test
    public void admit_TwoPartToken_ThrowsMalformed() {
        assertEquals(SessionProblem.MALFORMED, problemOf(requestWith(TWO_PART_TOKEN)));
    }

    @Test
    public void admit_TamperedPayload_ThrowsBadSignature() {
        assertEquals(SessionProblem.BAD_SIGNATURE, problemOf(requestWith(tamperedPayload(tokenValue()))));
    }

    @Test
    public void admit_RevokedToken_ThrowsRevoked() throws Exception {
        revocations.revoke(token.getClaims());

        assertEquals(SessionProblem.REVOKED, problemOf(requestWith(tokenValue())));
    }

    @Test
    public void admit_SessionProblem_RejectsAsAuthentication() {
        SessionRejectedException rejection = assertThrows(SessionRejectedException.class,
                () -> gate.admit(requestWithout(), Access.anyRole(), SOURCE_IP));

        assertEquals(ErrorCategory.AUTHENTICATION, rejection.getCategory());
    }

    @Test
    public void admit_SessionProblem_NamesTheAction() {
        SessionRejectedException rejection = assertThrows(SessionRejectedException.class,
                () -> gate.admit(requestWithout(), Access.anyRole(), SOURCE_IP));

        assertEquals(Action.LOGOUT, rejection.getRejection().getAction());
    }

    @Test
    public void admit_RoleNotAllowed_RejectsAsPermission() {
        PermissionDeniedException rejection = assertThrows(PermissionDeniedException.class,
                () -> gate.admit(requestWith(tokenValue()), Access.onlyFor(Role.AUDITOR), SOURCE_IP));

        assertEquals(ErrorCategory.PERMISSION, rejection.getCategory());
    }

    @Test
    public void admit_RoleNotAllowed_NamesTheUser() {
        PermissionDeniedException rejection = assertThrows(PermissionDeniedException.class,
                () -> gate.admit(requestWith(tokenValue()), Access.onlyFor(Role.AUDITOR), SOURCE_IP));

        assertEquals(TestSessions.OPERATOR.getUsername(), rejection.getDenial().getUsername());
    }

    @Test
    public void admit_RoleNotAllowed_NamesTheAction() {
        PermissionDeniedException rejection = assertThrows(PermissionDeniedException.class,
                () -> gate.admit(requestWith(tokenValue()), Access.onlyFor(Role.AUDITOR), SOURCE_IP));

        assertEquals(Action.LOGOUT, rejection.getDenial().getAction());
    }

    @Test
    public void admit_AllowedRole_PutsUserInContext() throws Exception {
        RequestContext context = gate.admit(requestWith(tokenValue()), Access.onlyFor(Role.OPERATOR), SOURCE_IP);

        assertEquals(TestSessions.OPERATOR.getUsername(), context.getSession().get().getUsername());
    }

    @Test
    public void admit_AccountStoreUnavailable_RejectsAsInternal() {
        SessionGate broken = new SessionGate(new SessionAuthenticator(codec, revocations,
                new UnavailableCredentialStore()));

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> broken.admit(requestWith(tokenValue()), Access.anyRole(), SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    @Test
    public void admit_UnreadableStoredRole_RejectsAsInternal() {
        SessionGate broken = new SessionGate(new SessionAuthenticator(codec, revocations,
                new UnreadableRoleCredentialStore()));

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> broken.admit(requestWith(tokenValue()), Access.anyRole(), SOURCE_IP));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    private String tokenValue() {
        return token.getToken().getValue();
    }

    private SessionProblem problemOf(ActionRequest request) {
        SessionRejectedException rejection = assertThrows(SessionRejectedException.class,
                () -> gate.admit(request, Access.anyRole(), SOURCE_IP));

        return rejection.getRejection().getFailure().getProblem();
    }

    private static ActionRequest requestWith(String tokenValue) {
        JsonObject content = new JsonObject();
        content.addProperty(SessionGate.TOKEN_FIELD, tokenValue);

        return new ActionRequest(Action.LOGOUT, content);
    }

    private static ActionRequest requestWithout() {
        return new ActionRequest(Action.LOGOUT, new JsonObject());
    }

    private static String tamperedPayload(String tokenValue) {
        int changedIndex = tokenValue.indexOf(SessionToken.SEPARATOR) + 1;
        String replacement = CHANGED_CHARACTER;
        if (tokenValue.startsWith(CHANGED_CHARACTER, changedIndex)) {
            replacement = OTHER_CHARACTER;
        }

        return tokenValue.substring(0, changedIndex) + replacement + tokenValue.substring(changedIndex + 1);
    }
}
