package mx.uv.fei.securevault.proxy.pipeline;


import static org.junit.jupiter.api.Assertions.assertEquals;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;


class ErrorReplyFactoryTest {

    private static final String TRACE_ID = "trace-7";

    private final ErrorReplyFactory factory = new ErrorReplyFactory(() -> TRACE_ID);

    @Test
    void error_AnyCategory_SetsErrorStatus() {
        JsonObject reply = parse(factory.error(ErrorCategory.INTERNAL));

        assertEquals(ErrorReplyFactory.ERROR_STATUS, reply.get(ErrorReplyFactory.STATUS_FIELD).getAsString());
    }

    @Test
    void error_IntegrityCategory_SetsItsCode() {
        JsonObject reply = parse(factory.error(ErrorCategory.INTEGRITY));

        assertEquals(ErrorCategory.INTEGRITY.getCode(), reply.get(ErrorReplyFactory.CODE_FIELD).getAsInt());
    }

    @Test
    void error_AnyCategory_SetsTraceId() {
        JsonObject reply = parse(factory.error(ErrorCategory.INVALID_INPUT));

        assertEquals(TRACE_ID, reply.get(ErrorReplyFactory.TRACE_ID_FIELD).getAsString());
    }

    private static JsonObject parse(String json) {
        return JsonParser.parseString(json).getAsJsonObject();
    }
}
