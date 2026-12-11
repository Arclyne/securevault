package mx.uv.fei.securevault.core.order;


import java.nio.charset.StandardCharsets;
import java.util.StringJoiner;


public final class SignedDecisionContent {

    private static final String MISSING_ORDER_MESSAGE = "The decided order is required";

    private SignedDecisionContent() {
    }

    public static byte[] of(OpenedOrder order, DecisionTerms terms) {
        if (order == null || terms == null) {
            throw new IllegalArgumentException(MISSING_ORDER_MESSAGE);
        }
        StringJoiner content = new StringJoiner(SignedOrderContent.SEPARATOR);
        content.add(order.getRequester().getValue());
        content.add(SignedOrderContent.textOf(order.getOrder()));
        content.add(terms.getDecision().getProtocolValue());
        content.add(terms.getDecidedAt().getValue());

        return content.toString().getBytes(StandardCharsets.UTF_8);
    }
}
