package mx.uv.fei.securevault.core.protocol;


import java.util.List;

import mx.uv.fei.securevault.core.order.OrderVerdict;
import mx.uv.fei.securevault.core.session.SessionClaims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


public final class CorruptOrderRecorder {

    static final String ORDER_ID_PREFIX = "id=";
    private static final Logger log = LoggerFactory.getLogger(CorruptOrderRecorder.class);
    private static final String CORRUPT_LOG = "[{}] Order {} is corrupt: {}";
    private static final String NOT_RECORDED_LOG = "[{}] Corrupt order {} could not be recorded";

    private final AuditTrail auditTrail;
    private final TraceIdGenerator traceIds;

    public CorruptOrderRecorder(AuditTrail auditTrail, TraceIdGenerator traceIds) {
        this.auditTrail = auditTrail;
        this.traceIds = traceIds;
    }

    int recordCorrupt(String sourceIp, SessionClaims session, List<OrderVerdict> verdicts) {
        int recorded = 0;
        for (OrderVerdict verdict : verdicts) {
            boolean written = verdict.getTampering()
                    .map(tampering -> record(sourceIp,
                            new TamperingReport(session.getUsername(), labelOf(verdict), tampering)))
                    .orElse(false);
            if (written) {
                recorded++;
            }
        }

        return recorded;
    }

    private boolean record(String sourceIp, TamperingReport report) {
        String traceId = traceIds.next();
        log.warn(CORRUPT_LOG, traceId, report.getFolio(), report.getTampering());
        boolean recorded = true;
        try {
            auditTrail.orderTampered(sourceIp, report, traceId);
        } catch (AuditFailureException e) {
            log.error(NOT_RECORDED_LOG, traceId, report.getFolio(), e);
            recorded = false;
        }

        return recorded;
    }

    private static String labelOf(OrderVerdict verdict) {
        return verdict.getFolio().orElse(ORDER_ID_PREFIX + verdict.getOrderId());
    }
}
