package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


public class ResponseFactoryTest {

    private static final String FORGED_STATUS = "FORGED";
    private static final String TRACE_ID = "0A1B2C3D";

    private final ResponseFactory responseFactory = new ResponseFactory();

    @Test
    public void success_PayloadWithReservedField_KeepsOkStatus() {
        JsonObject payload = new JsonObject();
        payload.addProperty(ResponseFactory.STATUS_FIELD, FORGED_STATUS);

        JsonObject response = parse(responseFactory.success(payload));

        assertEquals(ResponseStatus.OK.getProtocolValue(), response.get(ResponseFactory.STATUS_FIELD).getAsString());
    }

    @Test
    public void success_AnyPayload_NestsPayloadUnderData() {
        JsonObject payload = new JsonObject();
        payload.addProperty(ResponseFactory.MESSAGE_FIELD, PingHandler.PONG_MESSAGE);

        JsonObject response = parse(responseFactory.success(payload));

        assertEquals(payload, response.getAsJsonObject(ResponseFactory.DATA_FIELD));
    }

    @Test
    public void error_IntegrityCategory_ReturnsIntegrityCode() {
        JsonObject response = parse(responseFactory.error(ErrorCategory.INTEGRITY, TRACE_ID));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), response.get(ResponseFactory.CODE_FIELD).getAsInt());
    }

    private JsonObject parse(String responseLine) {
        return JsonParser.parseString(responseLine).getAsJsonObject();
    }
}
