package mx.uv.fei.securevault.core.protocol;


import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


public class EnvelopeParserTest {

    private static final String NOT_JSON = "{\"keyId\":";
    private static final String JSON_ARRAY = "[1,2]";
    private static final String TEXT_TIMESTAMP = "1765420000";
    private static final double FRACTIONAL_TIMESTAMP = 1765420000.5;

    private final EnvelopeParser parser = new EnvelopeParser();

    @Test
    public void parse_SignedLine_ReadsBody() throws Exception {
        String line = TestProxySigner.lineFor(TestProxySigner.PING_BODY);

        ProxyEnvelope envelope = parser.parse(line);

        assertEquals(TestProxySigner.PING_BODY, envelope.getBody());
    }

    @Test
    public void parse_SignedLine_ReadsKeyId() throws Exception {
        String line = TestProxySigner.lineFor(TestProxySigner.PING_BODY);

        ProxyEnvelope envelope = parser.parse(line);

        assertEquals(TestProxySigner.KEY_ID, envelope.getKeyId());
    }

    @Test
    public void parse_NotJson_RejectsAsIntegrity() {
        ErrorCategory category = rejectionCategory(NOT_JSON);

        assertEquals(ErrorCategory.INTEGRITY, category);
    }

    @Test
    public void parse_JsonArray_ThrowsRequestRejectedException() {
        assertThrows(RequestRejectedException.class, () -> parser.parse(JSON_ARRAY));
    }

    @Test
    public void parse_MissingSignature_ThrowsRequestRejectedException() throws Exception {
        JsonObject envelope = signedJson();
        envelope.remove(EnvelopeParser.SIGNATURE_FIELD);

        assertThrows(RequestRejectedException.class, () -> parser.parse(envelope.toString()));
    }

    @Test
    public void parse_TimestampAsText_ThrowsRequestRejectedException() throws Exception {
        JsonObject envelope = signedJson();
        envelope.addProperty(EnvelopeParser.TIMESTAMP_FIELD, TEXT_TIMESTAMP);

        assertThrows(RequestRejectedException.class, () -> parser.parse(envelope.toString()));
    }

    @Test
    public void parse_FractionalTimestamp_ThrowsRequestRejectedException() throws Exception {
        JsonObject envelope = signedJson();
        envelope.addProperty(EnvelopeParser.TIMESTAMP_FIELD, FRACTIONAL_TIMESTAMP);

        assertThrows(RequestRejectedException.class, () -> parser.parse(envelope.toString()));
    }

    @Test
    public void parse_BodyAsObject_ThrowsRequestRejectedException() throws Exception {
        JsonObject envelope = signedJson();
        envelope.add(EnvelopeParser.BODY_FIELD, new JsonObject());

        assertThrows(RequestRejectedException.class, () -> parser.parse(envelope.toString()));
    }

    private JsonObject signedJson() throws Exception {
        return JsonParser.parseString(TestProxySigner.lineFor(TestProxySigner.PING_BODY)).getAsJsonObject();
    }

    private ErrorCategory rejectionCategory(String line) {
        ErrorCategory category = null;
        try {
            parser.parse(line);
        } catch (RequestRejectedException e) {
            category = e.getCategory();
        }

        return category;
    }
}
