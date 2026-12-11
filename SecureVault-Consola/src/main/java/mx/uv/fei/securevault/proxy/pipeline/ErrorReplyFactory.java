package mx.uv.fei.securevault.proxy.pipeline;


import java.util.function.Supplier;

import com.google.gson.JsonObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class ErrorReplyFactory {

    public static final String STATUS_FIELD = "status";
    public static final String CODE_FIELD = "code";
    public static final String TRACE_ID_FIELD = "traceId";
    public static final String ERROR_STATUS = "ERROR";

    private static final Logger log = LoggerFactory.getLogger(ErrorReplyFactory.class);
    private static final String ERROR_REPLY_LOG = "Error {} sent to the client with trace {}";

    private final Supplier<String> traceIds;

    public ErrorReplyFactory(Supplier<String> traceIds) {
        this.traceIds = traceIds;
    }

    public String error(ErrorCategory category) {
        String traceId = traceIds.get();
        JsonObject reply = new JsonObject();
        reply.addProperty(STATUS_FIELD, ERROR_STATUS);
        reply.addProperty(CODE_FIELD, category.getCode());
        reply.addProperty(TRACE_ID_FIELD, traceId);
        log.info(ERROR_REPLY_LOG, category.getCode(), traceId);

        return reply.toString();
    }
}
