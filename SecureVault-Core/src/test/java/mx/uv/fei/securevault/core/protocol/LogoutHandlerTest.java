package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Collections;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.session.InMemoryRevocationStore;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.SessionProblem;
import mx.uv.fei.securevault.core.session.TestSessions;
import mx.uv.fei.securevault.core.session.UnavailableRevocationStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class LogoutHandlerTest {

    private static final Instant NOW = Instant.parse("2026-12-11T17:00:00Z");
    private static final String SOURCE_IP = "192.168.10.20";

    private InMemoryRevocationStore revocations;
    private RecordingAuditTrail trail;
    private LogoutHandler handler;
    private SessionClaims session;
    private RequestContext context;

    @BeforeEach
    public void createHandler() {
        revocations = new InMemoryRevocationStore();
        trail = new RecordingAuditTrail();
        handler = new LogoutHandler(revocations, trail);
        session = TestSessions.operatorClaims(NOW);
        context = new RequestContext(SOURCE_IP, session);
    }

    @Test
    public void handle_Session_RevokesItsToken() throws Exception {
        handler.handle(new JsonObject(), context);

        assertTrue(revocations.isRevoked(session.getTokenId()));
    }

    @Test
    public void handle_Session_ReturnsLoggedOut() throws Exception {
        JsonObject payload = handler.handle(new JsonObject(), context);

        assertEquals(LogoutHandler.LOGGED_OUT_MESSAGE, payload.get(ResponseFactory.MESSAGE_FIELD).getAsString());
    }

    @Test
    public void handle_Session_RecordsLogout() throws Exception {
        handler.handle(new JsonObject(), context);

        assertEquals(Collections.singletonList(session), trail.getLogouts());
    }

    @Test
    public void handle_AlreadyRevoked_ThrowsRevoked() throws Exception {
        revocations.revoke(session);

        SessionRejectedException rejection = assertThrows(SessionRejectedException.class,
                () -> handler.handle(new JsonObject(), context));

        assertEquals(SessionProblem.REVOKED, rejection.getRejection().getFailure().getProblem());
    }

    @Test
    public void handle_AlreadyRevoked_RecordsNoLogout() throws Exception {
        revocations.revoke(session);
        assertThrows(SessionRejectedException.class, () -> handler.handle(new JsonObject(), context));

        assertEquals(Collections.emptyList(), trail.getLogouts());
    }

    @Test
    public void handle_NoSession_RejectsAsInternal() {
        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> handler.handle(new JsonObject(), new RequestContext(SOURCE_IP)));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    @Test
    public void handle_StoreUnavailable_RejectsAsInternal() {
        LogoutHandler broken = new LogoutHandler(new UnavailableRevocationStore(), trail);

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> broken.handle(new JsonObject(), context));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }

    @Test
    public void handle_AuditUnavailable_RejectsAsInternal() {
        LogoutHandler unaudited = new LogoutHandler(revocations, new FailingAuditTrail());

        RequestRejectedException rejection = assertThrows(RequestRejectedException.class,
                () -> unaudited.handle(new JsonObject(), context));

        assertEquals(ErrorCategory.INTERNAL, rejection.getCategory());
    }
}
