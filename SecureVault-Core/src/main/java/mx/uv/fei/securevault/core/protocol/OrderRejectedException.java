package mx.uv.fei.securevault.core.protocol;


import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

import mx.uv.fei.securevault.core.order.OrderRefusal;


public final class OrderRejectedException extends RequestRejectedException {

    private static final long serialVersionUID = 1L;
    private static final String ORDER_REJECTED_MESSAGE = "Order rejected: ";
    private static final Map<OrderRefusal, ErrorCategory> CATEGORIES = categories();

    private final transient OrderRejection rejection;

    public OrderRejectedException(OrderRejection rejection) {
        super(categoryOf(rejection.getReason()), ORDER_REJECTED_MESSAGE + rejection.getReason());
        this.rejection = rejection;
    }

    public OrderRejectedException(OrderRejection rejection, Throwable cause) {
        super(categoryOf(rejection.getReason()), ORDER_REJECTED_MESSAGE + rejection.getReason(), cause);
        this.rejection = rejection;
    }

    public OrderRejection getRejection() {
        return rejection;
    }

    @Override
    public void recordIn(AuditTrail auditTrail, String sourceIp, String traceId) throws AuditFailureException {
        auditTrail.orderRejected(sourceIp, rejection, traceId);
    }

    private static ErrorCategory categoryOf(OrderRefusal reason) {
        return CATEGORIES.getOrDefault(reason, ErrorCategory.INTERNAL);
    }

    private static Map<OrderRefusal, ErrorCategory> categories() {
        Map<OrderRefusal, ErrorCategory> categories = new EnumMap<>(OrderRefusal.class);
        categories.put(OrderRefusal.CREATED_AT_OUT_OF_RANGE, ErrorCategory.INVALID_INPUT);
        categories.put(OrderRefusal.DUPLICATE_FOLIO, ErrorCategory.INVALID_INPUT);
        categories.put(OrderRefusal.INVALID_SIGNATURE, ErrorCategory.INTEGRITY);

        return Collections.unmodifiableMap(categories);
    }
}
