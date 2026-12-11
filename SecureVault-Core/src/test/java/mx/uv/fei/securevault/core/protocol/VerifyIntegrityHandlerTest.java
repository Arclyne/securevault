package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Collections;
import java.util.Optional;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.core.session.SessionClaims;
import mx.uv.fei.securevault.core.session.TestSessions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


public class VerifyIntegrityHandlerTest {

    private static final Instant ISSUED_AT = Instant.parse("2026-12-11T17:00:00Z");
    private static final String ALTERED_STATUS = "ENTRY_ALTERED";
    private static final long BROKEN_ENTRY_ID = 12L;
    private static final boolean NOT_RECORDED = false;

    private FixedIntegrityChecker checker;
    private SessionClaims auditor;
    private RequestContext context;

    @BeforeEach
    public void createHandler() {
        checker = new FixedIntegrityChecker();
        auditor = TestSessions.auditorClaims(ISSUED_AT);
        context = new RequestContext(TestAuditRows.SOURCE_IP, auditor);
    }

    @Test
    public void handle_IntactChain_ReturnsIntactStatus() throws Exception {
        JsonObject chain = chain();

        assertEquals(FixedIntegrityChecker.INTACT_STATUS, chain.get(VerifyIntegrityHandler.STATUS_FIELD).getAsString());
    }

    @Test
    public void handle_IntactChain_ReturnsConsistent() throws Exception {
        JsonObject chain = chain();

        assertTrue(chain.get(VerifyIntegrityHandler.CONSISTENT_FIELD).getAsBoolean());
    }

    @Test
    public void handle_IntactChain_ReturnsNullBrokenEntry() throws Exception {
        JsonObject chain = chain();

        assertTrue(chain.get(VerifyIntegrityHandler.BROKEN_ENTRY_FIELD).isJsonNull());
    }

    @Test
    public void handle_AlteredChain_ReturnsInconsistent() throws Exception {
        checker.reportWith(new ChainReport(ALTERED_STATUS, false, Optional.of(BROKEN_ENTRY_ID), NOT_RECORDED));
        JsonObject chain = chain();

        assertFalse(chain.get(VerifyIntegrityHandler.CONSISTENT_FIELD).getAsBoolean());
    }

    @Test
    public void handle_UnrecordedCheck_ReturnsNotRecorded() throws Exception {
        checker.reportWith(new ChainReport(ALTERED_STATUS, false, Optional.of(BROKEN_ENTRY_ID), NOT_RECORDED));
        JsonObject chain = chain();

        assertFalse(chain.get(VerifyIntegrityHandler.RECORDED_FIELD).getAsBoolean());
    }

    @Test
    public void handle_AlteredChain_ReturnsBrokenEntry() throws Exception {
        checker.reportWith(new ChainReport(ALTERED_STATUS, false, Optional.of(BROKEN_ENTRY_ID), NOT_RECORDED));
        JsonObject chain = chain();

        assertEquals(BROKEN_ENTRY_ID, chain.get(VerifyIntegrityHandler.BROKEN_ENTRY_FIELD).getAsLong());
    }

    @Test
    public void handle_AnyRequest_ChecksAsTheAuditor() throws Exception {
        chain();

        assertEquals(Collections.singletonList(auditor), checker.getCheckers());
    }

    @Test
    public void handle_UnavailableChecker_RejectsAsInternal() {
        checker.breakStorage();

        assertEquals(ErrorCategory.INTERNAL, categoryOf(context));
    }

    @Test
    public void handle_MissingSession_RejectsAsInternal() {
        assertEquals(ErrorCategory.INTERNAL, categoryOf(new RequestContext(TestAuditRows.SOURCE_IP)));
    }

    private JsonObject chain() throws Exception {
        return new VerifyIntegrityHandler(checker).handle(new JsonObject(), context)
                .getAsJsonObject(VerifyIntegrityHandler.CHAIN_FIELD);
    }

    private ErrorCategory categoryOf(RequestContext target) {
        VerifyIntegrityHandler handler = new VerifyIntegrityHandler(checker);

        return assertThrows(RequestRejectedException.class,
                () -> handler.handle(new JsonObject(), target)).getCategory();
    }
}
