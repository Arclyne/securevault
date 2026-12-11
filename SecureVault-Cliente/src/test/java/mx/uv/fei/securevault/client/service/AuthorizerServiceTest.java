package mx.uv.fei.securevault.client.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.Decision;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.domain.SignedDecision;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.UserSession;
import org.junit.jupiter.api.Test;


class AuthorizerServiceTest {

    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String OTHER_FOLIO = "00000000-0000-4000-8000-000000000000";
    private static final String TOKEN = "token-value";
    private static final String DECIDED_AT = "2026-12-11T17:05:00.123Z";
    private static final char[] TOTP = "123456".toCharArray();
    private static final byte[] CONTENT = "%PDF-1.7".getBytes(StandardCharsets.US_ASCII);
    private static final String ENCODED_CONTENT = Base64.getEncoder().encodeToString(CONTENT);

    @Test
    void listPendingOrders_AnyAnswer_SendsListAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(pendingAnswer());

        new AuthorizerService(channel).listPendingOrders(session());

        assertEquals("LIST_PENDING_ORDERS", channel.lastRequest().get("action").getAsString());
    }

    @Test
    void listPendingOrders_AnyAnswer_SendsToken() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(pendingAnswer());

        new AuthorizerService(channel).listPendingOrders(session());

        assertEquals(TOKEN, channel.lastRequest().get("token").getAsString());
    }

    @Test
    void listPendingOrders_OneOrder_ReadsRequester() throws ServerCallException {
        AuthorizerService service = new AuthorizerService(new RecordingChannel(pendingAnswer()));

        PendingOrderList list = service.listPendingOrders(session());

        assertEquals("operador1", list.getOrders().get(0).getRequester());
    }

    @Test
    void listPendingOrders_SkippedOrders_ReadsCount() throws ServerCallException {
        AuthorizerService service = new AuthorizerService(new RecordingChannel(pendingAnswer()));

        PendingOrderList list = service.listPendingOrders(session());

        assertEquals(2, list.getSkipped());
    }

    @Test
    void listPendingOrders_MissingOrders_IsRejected() {
        JsonObject answer = new JsonObject();
        answer.addProperty("skipped", 0);
        AuthorizerService service = new AuthorizerService(new RecordingChannel(answer));

        assertThrows(ServerCallException.class, () -> service.listPendingOrders(session()));
    }

    @Test
    void getOrder_AnyAnswer_SendsFolio() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(detailAnswer(FOLIO, ENCODED_CONTENT));

        new AuthorizerService(channel).getOrder(session(), FOLIO);

        assertEquals(FOLIO, channel.lastRequest().get("folio").getAsString());
    }

    @Test
    void getOrder_DocumentInBase64_DecodesContent() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(detailAnswer(FOLIO, ENCODED_CONTENT));

        OrderDetail order = new AuthorizerService(channel).getOrder(session(), FOLIO);

        assertArrayEquals(CONTENT, order.getDocuments().get(0).getContent());
    }

    @Test
    void getOrder_OtherFolioInAnswer_IsRejected() {
        AuthorizerService service = new AuthorizerService(new RecordingChannel(
                detailAnswer(OTHER_FOLIO, ENCODED_CONTENT)));

        assertThrows(ServerCallException.class, () -> service.getOrder(session(), FOLIO));
    }

    @Test
    void getOrder_ContentNotBase64_IsRejected() {
        AuthorizerService service = new AuthorizerService(new RecordingChannel(detailAnswer(FOLIO, "***")));

        assertThrows(ServerCallException.class, () -> service.getOrder(session(), FOLIO));
    }

    @Test
    void getOrder_NoDocuments_IsRejected() {
        JsonObject answer = detailAnswer(FOLIO, ENCODED_CONTENT);
        answer.add("documents", new JsonArray());
        AuthorizerService service = new AuthorizerService(new RecordingChannel(answer));

        assertThrows(ServerCallException.class, () -> service.getOrder(session(), FOLIO));
    }

    @Test
    void listPendingOrders_SkippedNotNumber_IsRejected() {
        JsonObject answer = pendingAnswer();
        answer.addProperty("skipped", "dos");
        AuthorizerService service = new AuthorizerService(new RecordingChannel(answer));

        assertThrows(ServerCallException.class, () -> service.listPendingOrders(session()));
    }

    @Test
    void decideOrder_ConfirmedAnswer_SendsDecideAction() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(decidedAnswer(FOLIO, "RECHAZADA"));

        new AuthorizerService(channel).decideOrder(session(), rejection(), TOTP);

        assertEquals("DECIDE_ORDER", channel.lastRequest().get("action").getAsString());
    }

    @Test
    void decideOrder_ConfirmedAnswer_SendsProtocolDecision() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(decidedAnswer(FOLIO, "RECHAZADA"));

        new AuthorizerService(channel).decideOrder(session(), rejection(), TOTP);

        assertEquals("RECHAZADA", channel.lastRequest().get("decision").getAsString());
    }

    @Test
    void decideOrder_ConfirmedAnswer_SendsDecidedAt() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(decidedAnswer(FOLIO, "RECHAZADA"));

        new AuthorizerService(channel).decideOrder(session(), rejection(), TOTP);

        assertEquals(DECIDED_AT, channel.lastRequest().get("decidedAt").getAsString());
    }

    @Test
    void decideOrder_ConfirmedAnswer_SendsTotpCode() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(decidedAnswer(FOLIO, "RECHAZADA"));

        new AuthorizerService(channel).decideOrder(session(), rejection(), TOTP);

        assertEquals("123456", channel.lastRequest().get("totpCode").getAsString());
    }

    @Test
    void decideOrder_ConfirmedAnswer_SendsSignatureInBase64() throws ServerCallException {
        RecordingChannel channel = new RecordingChannel(decidedAnswer(FOLIO, "RECHAZADA"));

        new AuthorizerService(channel).decideOrder(session(), rejection(), TOTP);

        assertEquals("AQID", channel.lastRequest().get("authorizerSignature").getAsString());
    }

    @Test
    void decideOrder_OtherStatusInAnswer_IsRejected() {
        AuthorizerService service = new AuthorizerService(new RecordingChannel(decidedAnswer(FOLIO, "APROBADA")));

        assertThrows(ServerCallException.class, () -> service.decideOrder(session(), rejection(), TOTP));
    }

    @Test
    void decideOrder_OtherFolioInAnswer_IsRejected() {
        AuthorizerService service = new AuthorizerService(new RecordingChannel(
                decidedAnswer(OTHER_FOLIO, "RECHAZADA")));

        assertThrows(ServerCallException.class, () -> service.decideOrder(session(), rejection(), TOTP));
    }

    @Test
    void decideOrder_OtherMessageInAnswer_IsRejected() {
        JsonObject answer = decidedAnswer(FOLIO, "RECHAZADA");
        answer.addProperty("message", "SOMETHING_ELSE");
        AuthorizerService service = new AuthorizerService(new RecordingChannel(answer));

        assertThrows(ServerCallException.class, () -> service.decideOrder(session(), rejection(), TOTP));
    }

    @Test
    void decideOrder_OtherDecidedAtInAnswer_IsRejected() {
        JsonObject answer = decidedAnswer(FOLIO, "RECHAZADA");
        answer.addProperty("decidedAt", "2026-12-11T17:06:00.000Z");
        AuthorizerService service = new AuthorizerService(new RecordingChannel(answer));

        assertThrows(ServerCallException.class, () -> service.decideOrder(session(), rejection(), TOTP));
    }

    private static SignedDecision rejection() {
        return new SignedDecision(FOLIO, Decision.REJECT, DECIDED_AT, new byte[]{1, 2, 3});
    }

    private static JsonObject decidedAnswer(String folio, String status) {
        JsonObject answer = new JsonObject();
        answer.addProperty("message", "ORDER_DECIDED");
        answer.addProperty("folio", folio);
        answer.addProperty("status", status);
        answer.addProperty("decidedAt", DECIDED_AT);

        return answer;
    }

    private static UserSession session() {
        return new UserSession("autorizador1", Role.AUTHORIZER, TOKEN);
    }

    private static JsonObject pendingAnswer() {
        JsonObject order = new JsonObject();
        order.addProperty("folio", FOLIO);
        order.addProperty("requester", "operador1");
        order.addProperty("amount", "1500.00");
        order.addProperty("createdAt", "2026-12-11T17:05:00.123Z");
        JsonArray orders = new JsonArray();
        orders.add(order);
        JsonObject answer = new JsonObject();
        answer.add("orders", orders);
        answer.addProperty("skipped", 2);

        return answer;
    }

    private static JsonObject detailAnswer(String folio, String content) {
        JsonObject document = new JsonObject();
        document.addProperty("name", "factura.pdf");
        document.addProperty("hash", "abc");
        document.addProperty("content", content);
        JsonArray documents = new JsonArray();
        documents.add(document);
        JsonObject answer = new JsonObject();
        answer.addProperty("folio", folio);
        answer.addProperty("requester", "operador1");
        answer.addProperty("status", "PENDIENTE");
        answer.addProperty("amount", "1500.00");
        answer.addProperty("beneficiary", "José Pérez");
        answer.addProperty("description", "Pago");
        answer.addProperty("createdAt", "2026-12-11T17:05:00.123Z");
        answer.add("documents", documents);
        answer.addProperty("requesterSignature", "AQID");
        answer.addProperty("requesterPublicKey", "AQID");

        return answer;
    }
}
