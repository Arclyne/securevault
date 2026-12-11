package mx.uv.fei.securevault.client.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Optional;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.UserSession;
import org.junit.jupiter.api.Test;


class AuditServiceTest {

    private static final String TOKEN = "token-value";
    private static final String ACTION = "action";
    private static final String TOKEN_FIELD = "token";
    private static final String ENTRY_ACTION = "INICIO_SESION";
    private static final String OPERATOR = "operador1";
    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String SIGNATURE_INVALID = "AUTHORIZER_SIGNATURE_INVALID";
    private static final String ENTRY_ALTERED = "ENTRY_ALTERED";
    private static final long ENTRY_ID = 42L;
    private static final long BROKEN_ENTRY_ID = 12L;

    @Test
    void listAuditLog_ValidAnswer_SendsListAuditLogAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(logAnswer(entry()));

        new AuditService(channel).listAuditLog(session());

        assertEquals("LIST_AUDIT_LOG", channel.lastRequest().get(ACTION).getAsString());
    }

    @Test
    void listAuditLog_ValidAnswer_SendsToken() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(logAnswer(entry()));

        new AuditService(channel).listAuditLog(session());

        assertEquals(TOKEN, channel.lastRequest().get(TOKEN_FIELD).getAsString());
    }

    @Test
    void listAuditLog_ValidAnswer_ReadsEntryId() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(logAnswer(entry()));

        long id = new AuditService(channel).listAuditLog(session()).get(0).getId();

        assertEquals(ENTRY_ID, id);
    }

    @Test
    void listAuditLog_ValidAnswer_ReadsEntryAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(logAnswer(entry()));

        String action = new AuditService(channel).listAuditLog(session()).get(0).getAction();

        assertEquals(ENTRY_ACTION, action);
    }

    @Test
    void listAuditLog_NullUser_ReadsUserAsNull() throws ServerCallException {
        JsonObject anonymous = entry();
        anonymous.add("user", null);
        RecordingChannel channel = new RecordingChannel(logAnswer(anonymous));

        String user = new AuditService(channel).listAuditLog(session()).get(0).getUsername();

        assertNull(user);
    }

    @Test
    void listAuditLog_EntryWithoutHash_ThrowsServerCallException() {
        JsonObject broken = entry();
        broken.remove("currentHash");
        AuditService service = new AuditService(new RecordingChannel(logAnswer(broken)));

        assertThrows(ServerCallException.class, () -> service.listAuditLog(session()));
    }

    @Test
    void listAuditLog_MissingEntries_ThrowsServerCallException() {
        AuditService service = new AuditService(new RecordingChannel(new JsonObject()));

        assertThrows(ServerCallException.class, () -> service.listAuditLog(session()));
    }

    @Test
    void verifyIntegrity_ValidAnswer_SendsVerifyIntegrityAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(integrityAnswer(chain("INTACT", true), new JsonArray()));

        new AuditService(channel).verifyIntegrity(session());

        assertEquals("VERIFY_INTEGRITY", channel.lastRequest().get(ACTION).getAsString());
    }

    @Test
    void verifyIntegrity_AlteredEntry_ReadsChainStatus() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(integrityAnswer(alteredChain(), new JsonArray()));

        String status = new AuditService(channel).verifyIntegrity(session()).getChainStatus();

        assertEquals(ENTRY_ALTERED, status);
    }

    @Test
    void verifyIntegrity_AlteredEntry_ReadsBrokenEntryId() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(integrityAnswer(alteredChain(), new JsonArray()));

        Optional<Long> broken = new AuditService(channel).verifyIntegrity(session()).getBrokenEntryId();

        assertEquals(Optional.of(BROKEN_ENTRY_ID), broken);
    }

    @Test
    void verifyIntegrity_IntactChain_HasNoBrokenEntryId() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(integrityAnswer(chain("INTACT", true), new JsonArray()));

        Optional<Long> broken = new AuditService(channel).verifyIntegrity(session()).getBrokenEntryId();

        assertFalse(broken.isPresent());
    }

    @Test
    void verifyIntegrity_CorruptOrder_ReadsTampering() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(integrityAnswer(chain("INTACT", true), corruptOrders()));

        String tampering = new AuditService(channel).verifyIntegrity(session()).getOrders().get(0).getTampering();

        assertEquals(SIGNATURE_INVALID, tampering);
    }

    @Test
    void verifyIntegrity_CorruptOrder_MarksOrderAsNotCorrect() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(integrityAnswer(chain("INTACT", true), corruptOrders()));

        boolean correct = new AuditService(channel).verifyIntegrity(session()).getOrders().get(0).isCorrect();

        assertFalse(correct);
    }

    @Test
    void verifyIntegrity_MissingChain_ThrowsServerCallException() {
        JsonObject data = new JsonObject();
        data.add("orders", new JsonArray());
        AuditService service = new AuditService(new RecordingChannel(data));

        assertThrows(ServerCallException.class, () -> service.verifyIntegrity(session()));
    }

    @Test
    void verifyIntegrity_TextBrokenEntryId_ThrowsServerCallException() {
        JsonObject chain = alteredChain();
        chain.addProperty("brokenEntryId", "12");
        AuditService service = new AuditService(new RecordingChannel(integrityAnswer(chain, new JsonArray())));

        assertThrows(ServerCallException.class, () -> service.verifyIntegrity(session()));
    }

    @Test
    void verifyIntegrity_ChainNotRecorded_ReportsNotFullyRecorded() throws ServerCallException {
        JsonObject chain = alteredChain();
        chain.addProperty("recorded", false);
        RecordingChannel channel = new RecordingChannel(integrityAnswer(chain, new JsonArray()));

        boolean recorded = new AuditService(channel).verifyIntegrity(session()).isFullyRecorded();

        assertFalse(recorded);
    }

    @Test
    void verifyIntegrity_MissingOrders_ThrowsServerCallException() {
        JsonObject data = new JsonObject();
        data.add("chain", alteredChain());
        data.addProperty("recordedOrders", 0);
        AuditService service = new AuditService(new RecordingChannel(data));

        assertThrows(ServerCallException.class, () -> service.verifyIntegrity(session()));
    }

    private static UserSession session() {
        return new UserSession("auditor1", Role.AUDITOR, TOKEN);
    }

    private static JsonObject entry() {
        JsonObject entry = new JsonObject();
        entry.addProperty("id", ENTRY_ID);
        entry.addProperty("timestamp", "2026-12-11T17:01:02.345Z");
        entry.addProperty("user", OPERATOR);
        entry.addProperty("sourceIp", "192.168.10.30");
        entry.addProperty("action", ENTRY_ACTION);
        entry.addProperty("result", "EXITO");
        entry.addProperty("detail", "detalle");
        entry.addProperty("previousHash", "aa");
        entry.addProperty("currentHash", "bb");

        return entry;
    }

    private static JsonObject logAnswer(JsonObject entry) {
        JsonArray entries = new JsonArray();
        entries.add(entry);
        JsonObject data = new JsonObject();
        data.add("entries", entries);

        return data;
    }

    private static JsonObject chain(String status, boolean consistent) {
        JsonObject chain = new JsonObject();
        chain.addProperty("status", status);
        chain.addProperty("consistent", consistent);
        chain.add("brokenEntryId", null);
        chain.addProperty("recorded", true);

        return chain;
    }

    private static JsonObject alteredChain() {
        JsonObject chain = chain(ENTRY_ALTERED, false);
        chain.addProperty("brokenEntryId", BROKEN_ENTRY_ID);

        return chain;
    }

    private static JsonArray corruptOrders() {
        JsonObject order = new JsonObject();
        order.addProperty("id", 7L);
        order.addProperty("folio", FOLIO);
        order.addProperty("verdict", "CORRUPTA");
        order.addProperty("reason", SIGNATURE_INVALID);
        JsonArray orders = new JsonArray();
        orders.add(order);

        return orders;
    }

    private static JsonObject integrityAnswer(JsonObject chain, JsonArray orders) {
        JsonObject data = new JsonObject();
        data.add("chain", chain);
        data.add("orders", orders);
        data.addProperty("recordedOrders", orders.size());

        return data;
    }
}
