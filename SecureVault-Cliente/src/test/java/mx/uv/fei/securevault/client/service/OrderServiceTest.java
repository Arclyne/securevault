package mx.uv.fei.securevault.client.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

import com.google.gson.JsonObject;
import mx.uv.fei.securevault.client.domain.Amount;
import mx.uv.fei.securevault.client.domain.Beneficiary;
import mx.uv.fei.securevault.client.domain.Description;
import mx.uv.fei.securevault.client.domain.OrderContent;
import mx.uv.fei.securevault.client.domain.Role;
import mx.uv.fei.securevault.client.domain.SupportingDocument;
import mx.uv.fei.securevault.client.network.ServerCallException;
import mx.uv.fei.securevault.client.session.UserSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


class OrderServiceTest {

    private static final String FOLIO = "3f2b8c1e-5a7d-4e2f-9b1c-0d6e8f4a2c71";
    private static final String OTHER_FOLIO = "00000000-0000-4000-8000-000000000000";
    private static final String TOKEN = "token-value";
    private static final String DOCUMENT_NAME = "factura.pdf";
    private static final byte[] DOCUMENT_BYTES =
            "%PDF-1.7 SecureVault test document".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SIGNATURE = {1, 2, 3, 4};
    private static final String CREATED = "ORDER_CREATED";
    private static final String OTHER_MESSAGE = "SOMETHING_ELSE";

    @TempDir
    Path folder;

    @Test
    void createOrder_ConfirmedAnswer_SendsCreateOrderAction() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals("CREATE_ORDER", channel.lastRequest().get("action").getAsString());
    }

    @Test
    void createOrder_ConfirmedAnswer_SendsToken() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals(TOKEN, channel.lastRequest().get("token").getAsString());
    }

    @Test
    void createOrder_ConfirmedAnswer_SendsFolio() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals(FOLIO, channel.lastRequest().get("folio").getAsString());
    }

    @Test
    void createOrder_OneDocument_SendsDocumentName() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals(DOCUMENT_NAME, channel.lastRequest()
                .getAsJsonArray("documents").get(0).getAsJsonObject().get("name").getAsString());
    }

    @Test
    void createOrder_IntegerAmount_SendsTwoDecimals() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals("1500.00", channel.lastRequest().get("amount").getAsString());
    }

    @Test
    void createOrder_OneDocument_SendsDocumentInBase64() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals(Base64.getEncoder().encodeToString(DOCUMENT_BYTES), channel.lastRequest()
                .getAsJsonArray("documents").get(0).getAsJsonObject().get("content").getAsString());
    }

    @Test
    void createOrder_Signature_SendsSignatureInBase64() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals(Base64.getEncoder().encodeToString(SIGNATURE),
                channel.lastRequest().get("requesterSignature").getAsString());
    }

    @Test
    void createOrder_ConfirmedAnswer_ReturnsFolio() throws IOException, ServerCallException {
        RecordingChannel channel = new RecordingChannel(answer(CREATED, FOLIO));

        String folio = new OrderService(channel).createOrder(session(), content(), SIGNATURE);

        assertEquals(FOLIO, folio);
    }

    @Test
    void createOrder_OtherFolioInAnswer_ThrowsServerCallException() throws IOException {
        OrderService service = new OrderService(new RecordingChannel(answer(CREATED, OTHER_FOLIO)));
        OrderContent content = content();

        assertThrows(ServerCallException.class, () -> service.createOrder(session(), content, SIGNATURE));
    }

    @Test
    void createOrder_OtherMessageInAnswer_ThrowsServerCallException() throws IOException {
        OrderService service = new OrderService(new RecordingChannel(answer(OTHER_MESSAGE, FOLIO)));
        OrderContent content = content();

        assertThrows(ServerCallException.class, () -> service.createOrder(session(), content, SIGNATURE));
    }

    private OrderContent content() throws IOException {
        File document = folder.resolve(DOCUMENT_NAME).toFile();
        Files.write(document.toPath(), DOCUMENT_BYTES);

        return new OrderContent(FOLIO, new Amount("1500"), new Beneficiary("José Pérez"),
                new Description("Pago de factura 12\nmarzo"), SupportingDocument.fromFile(document));
    }

    private static UserSession session() {
        return new UserSession("operador1", Role.OPERATOR, TOKEN);
    }

    private static JsonObject answer(String message, String folio) {
        JsonObject data = new JsonObject();
        data.addProperty("message", message);
        data.addProperty("folio", folio);

        return data;
    }
}
