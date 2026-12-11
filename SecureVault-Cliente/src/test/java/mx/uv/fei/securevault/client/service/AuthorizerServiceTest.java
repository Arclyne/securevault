package mx.uv.fei.securevault.client.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.OrderDetail;
import mx.uv.fei.securevault.client.domain.PendingOrderList;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.UserSession;
import org.junit.jupiter.api.Test;


class AuthorizerServiceTest {

    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String OTHER_FOLIO = "00000000-0000-4000-8000-000000000000";
    private static final String TOKEN = "token-value";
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
